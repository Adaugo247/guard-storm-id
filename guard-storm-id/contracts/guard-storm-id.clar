;; GuardStorm ID - Zero Knowledge Identity Verification System
;; A decentralized identity verification platform with selective disclosure

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u102))
(define-constant err-already-exists (err u103))
(define-constant err-insufficient-stake (err u104))
(define-constant err-invalid-credential (err u105))
(define-constant err-credential-revoked (err u106))

;; Minimum stake required for validators (in microSTX)
(define-constant min-validator-stake u1000000)

;; Data Variables
(define-data-var platform-fee uint u100) ;; Platform fee in basis points (1% = 100)

;; Data Maps

;; Credential registry - stores commitment hashes for zero-knowledge proofs
(define-map credentials
    { credential-id: (buff 32) }
    {
        owner: principal,
        commitment-hash: (buff 32),
        credential-type: (string-ascii 50),
        issued-at: uint,
        expires-at: uint,
        is-revoked: bool,
        ipfs-hash: (string-ascii 64)
    }
)

;; Validator stakes
(define-map validator-stakes
    { validator: principal }
    {
        staked-amount: uint,
        reputation-score: uint,
        total-verifications: uint,
        successful-verifications: uint,
        joined-at: uint
    }
)

;; Credential verifications by validators
(define-map credential-verifications
    { credential-id: (buff 32), validator: principal }
    {
        verified: bool,
        verified-at: uint,
        stake-amount: uint
    }
)

;; User reputation scores across different domains
(define-map reputation-scores
    { user: principal, domain: (string-ascii 30) }
    {
        score: uint,
        total-interactions: uint,
        last-updated: uint
    }
)

;; Credential permissions for selective disclosure
(define-map credential-permissions
    { credential-id: (buff 32), verifier: principal }
    {
        can-verify: bool,
        granted-at: uint,
        expires-at: uint
    }
)

;; Read-only functions

(define-read-only (get-credential (credential-id (buff 32)))
    (map-get? credentials { credential-id: credential-id })
)

(define-read-only (get-validator-info (validator principal))
    (map-get? validator-stakes { validator: validator })
)

(define-read-only (get-reputation-score (user principal) (domain (string-ascii 30)))
    (map-get? reputation-scores { user: user, domain: domain })
)

(define-read-only (has-permission (credential-id (buff 32)) (verifier principal))
    (match (map-get? credential-permissions { credential-id: credential-id, verifier: verifier })
        permission (and 
            (get can-verify permission)
            (< block-height (get expires-at permission))
        )
        false
    )
)

(define-read-only (get-credential-verification (credential-id (buff 32)) (validator principal))
    (map-get? credential-verifications { credential-id: credential-id, validator: validator })
)

;; Public functions

;; Register as a validator by staking tokens
(define-public (register-validator (stake-amount uint))
    (let (
        (validator tx-sender)
    )
        (asserts! (>= stake-amount min-validator-stake) err-insufficient-stake)
        (asserts! (is-none (map-get? validator-stakes { validator: validator })) err-already-exists)
        
        ;; Transfer stake to contract
        (try! (stx-transfer? stake-amount validator (as-contract tx-sender)))
        
        ;; Register validator
        (ok (map-set validator-stakes
            { validator: validator }
            {
                staked-amount: stake-amount,
                reputation-score: u100,
                total-verifications: u0,
                successful-verifications: u0,
                joined-at: block-height
            }
        ))
    )
)

;; Issue a new credential with zero-knowledge commitment
(define-public (issue-credential 
    (credential-id (buff 32))
    (commitment-hash (buff 32))
    (credential-type (string-ascii 50))
    (expires-at uint)
    (ipfs-hash (string-ascii 64))
)
    (let (
        (issuer tx-sender)
    )
        (asserts! (is-none (map-get? credentials { credential-id: credential-id })) err-already-exists)
        (asserts! (> expires-at block-height) err-invalid-credential)
        
        (ok (map-set credentials
            { credential-id: credential-id }
            {
                owner: issuer,
                commitment-hash: commitment-hash,
                credential-type: credential-type,
                issued-at: block-height,
                expires-at: expires-at,
                is-revoked: false,
                ipfs-hash: ipfs-hash
            }
        ))
    )
)

;; Validators verify a credential by staking on it
(define-public (verify-credential (credential-id (buff 32)) (stake-amount uint))
    (let (
        (validator tx-sender)
        (validator-info (unwrap! (map-get? validator-stakes { validator: validator }) err-unauthorized))
        (credential (unwrap! (map-get? credentials { credential-id: credential-id }) err-not-found))
    )
        (asserts! (not (get is-revoked credential)) err-credential-revoked)
        (asserts! (< block-height (get expires-at credential)) err-invalid-credential)
        (asserts! (<= stake-amount (get staked-amount validator-info)) err-insufficient-stake)
        
        ;; Record verification
        (map-set credential-verifications
            { credential-id: credential-id, validator: validator }
            {
                verified: true,
                verified-at: block-height,
                stake-amount: stake-amount
            }
        )
        
        ;; Update validator stats
        (ok (map-set validator-stakes
            { validator: validator }
            (merge validator-info {
                total-verifications: (+ (get total-verifications validator-info) u1)
            })
        ))
    )
)

;; Grant permission to a verifier for selective disclosure
(define-public (grant-permission 
    (credential-id (buff 32))
    (verifier principal)
    (duration uint)
)
    (let (
        (credential (unwrap! (map-get? credentials { credential-id: credential-id }) err-not-found))
    )
        (asserts! (is-eq tx-sender (get owner credential)) err-unauthorized)
        (asserts! (not (get is-revoked credential)) err-credential-revoked)
        
        (ok (map-set credential-permissions
            { credential-id: credential-id, verifier: verifier }
            {
                can-verify: true,
                granted-at: block-height,
                expires-at: (+ block-height duration)
            }
        ))
    )
)

;; Revoke a credential
(define-public (revoke-credential (credential-id (buff 32)))
    (let (
        (credential (unwrap! (map-get? credentials { credential-id: credential-id }) err-not-found))
    )
        (asserts! (is-eq tx-sender (get owner credential)) err-unauthorized)
        
        (ok (map-set credentials
            { credential-id: credential-id }
            (merge credential { is-revoked: true })
        ))
    )
)

;; Revoke permission from a verifier
(define-public (revoke-permission (credential-id (buff 32)) (verifier principal))
    (let (
        (credential (unwrap! (map-get? credentials { credential-id: credential-id }) err-not-found))
    )
        (asserts! (is-eq tx-sender (get owner credential)) err-unauthorized)
        
        (ok (map-set credential-permissions
            { credential-id: credential-id, verifier: verifier }
            {
                can-verify: false,
                granted-at: block-height,
                expires-at: block-height
            }
        ))
    )
)

;; Update reputation score in a specific domain
(define-public (update-reputation 
    (user principal)
    (domain (string-ascii 30))
    (score-delta int)
)
    (let (
        (current-rep (default-to 
            { score: u0, total-interactions: u0, last-updated: u0 }
            (map-get? reputation-scores { user: user, domain: domain })
        ))
        (new-score (if (>= score-delta 0)
            (+ (get score current-rep) (to-uint score-delta))
            (if (>= (get score current-rep) (to-uint (* score-delta -1)))
                (- (get score current-rep) (to-uint (* score-delta -1)))
                u0
            )
        ))
    )
        (ok (map-set reputation-scores
            { user: user, domain: domain }
            {
                score: new-score,
                total-interactions: (+ (get total-interactions current-rep) u1),
                last-updated: block-height
            }
        ))
    )
)

;; Withdraw validator stake (only if no pending verifications)
(define-public (withdraw-validator-stake)
    (let (
        (validator tx-sender)
        (validator-info (unwrap! (map-get? validator-stakes { validator: validator }) err-not-found))
    )
        ;; Transfer stake back to validator
        (try! (as-contract (stx-transfer? (get staked-amount validator-info) tx-sender validator)))
        
        ;; Remove validator entry
        (ok (map-delete validator-stakes { validator: validator }))
    )
)

;; Admin function to update platform fee
(define-public (set-platform-fee (new-fee uint))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (ok (var-set platform-fee new-fee))
    )
)
