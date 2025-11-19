;; Enhanced Digital Identity Compliance Platform
;; A comprehensive Know Your Customer (KYC) verification system that manages user identity 
;; verification across multiple compliance levels with expiration tracking, authorized verifier 
;; management, and document integrity verification for regulatory compliance.

;; CONSTANTS AND CONFIGURATION
;; Contract ownership and authorization
(define-constant contract-platform-admin tx-sender)

;; Error codes for various failure scenarios
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-INSUFFICIENT-PRIVILEGES (err u101))
(define-constant ERR-USER-NOT-REGISTERED (err u102))
(define-constant ERR-VERIFICATION-ALREADY-EXISTS (err u103))
(define-constant ERR-INVALID-COMPLIANCE-TIER (err u104))
(define-constant ERR-VERIFICATION-EXPIRED (err u105))
(define-constant ERR-INVALID-VERIFIER-CREDENTIALS (err u106))
(define-constant ERR-PLATFORM-DISABLED (err u107))
(define-constant ERR-INVALID-DOCUMENT-HASH (err u108))
(define-constant ERR-VERIFICATION-NOT-ACTIVE (err u109))
(define-constant ERR-EXTENSION-EXCEEDS-LIMIT (err u110))

;; Identity verification compliance tier levels
(define-constant tier-none u0)
(define-constant tier-basic u1)
(define-constant tier-enhanced u2)
(define-constant tier-institutional u3)

;; Default system configuration values
(define-constant default-validity-period u144000)  ;; Approximately 100 days in blocks
(define-constant min-document-hash-length u32)
(define-constant max-extension-period u288000)  ;; Approximately 200 days

;; STATE VARIABLES AND DATA STORAGE
;; Global platform configuration variables
(define-data-var platform-enabled bool true)
(define-data-var standard-duration uint default-validity-period)
(define-data-var total-verified-users uint u0)
(define-data-var last-config-update-block uint stacks-block-height)

;; Core identity verification records storage
(define-map user-verification-records
  { user-principal: principal }
  {
    compliance-tier: uint,
    verification-block: uint,
    expiration-block: uint,
    verifier-principal: principal,
    document-hash: (buff 32),
    is-active: bool,
    last-update-block: uint,
    attempt-count: uint
  }
)

;; Authorized verifier management and tracking system
(define-map authorized-verifiers
  { verifier-principal: principal }
  { 
    is-active: bool,
    authorized-at-block: uint,
    max-tier-level: uint,
    total-verifications: uint,
    reputation-score: uint
  }
)

;; Compliance tier specifications and detailed requirements
(define-map tier-requirements
  { tier-level: uint }
  {
    required-documents: uint,
    validity-duration: uint,
    tier-description: (string-ascii 64),
    min-reputation-score: uint
  }
)

;; Document integrity tracking and verification registry
(define-map document-registry
  { document-hash: (buff 32) }
  {
    user-principal: principal,
    submission-block: uint,
    is-verified: bool,
    usage-count: uint
  }
)

;; INITIALIZATION AND SETUP FUNCTIONS
;; Initialize compliance tier specifications during contract deployment
(map-set tier-requirements
  { tier-level: tier-basic }
  {
    required-documents: u1,
    validity-duration: u144000,
    tier-description: "Basic personal identity verification with standard documents",
    min-reputation-score: u50
  }
)

(map-set tier-requirements
  { tier-level: tier-enhanced }
  {
    required-documents: u3,
    validity-duration: u72000,
    tier-description: "Enhanced due diligence with comprehensive background checks",
    min-reputation-score: u75
  }
)

(map-set tier-requirements
  { tier-level: tier-institutional }
  {
    required-documents: u5,
    validity-duration: u36000,
    tier-description: "Institutional-grade compliance for high-value transactions",
    min-reputation-score: u90
  }
)

;; PRIVATE UTILITY FUNCTIONS
;; Verify platform administrator access privileges
(define-private (is-platform-admin)
  (is-eq tx-sender contract-platform-admin)
)

;; Validate that a principal is not null/standard principal
(define-private (is-valid-principal (principal-to-check principal))
  (not (is-eq principal-to-check (as-contract tx-sender)))
)

;; Validate verifier authorization status and active credentials
(define-private (is-authorized-verifier (verifier principal))
  (match (map-get? authorized-verifiers { verifier-principal: verifier })
    verifier-data (get is-active verifier-data)
    false
  )
)

;; Check if current verification period has expired
(define-private (is-expired (expiration-block uint))
  (> stacks-block-height expiration-block)
)

;; Calculate verification expiration block height based on compliance tier
(define-private (calculate-expiration-block (tier uint))
  (match (map-get? tier-requirements { tier-level: tier })
    tier-specs (+ stacks-block-height (get validity-duration tier-specs))
    (+ stacks-block-height (var-get standard-duration))
  )
)

;; Validate compliance tier level within acceptable range
(define-private (is-valid-tier (tier uint))
  (and
    (>= tier tier-basic)
    (<= tier tier-institutional)
  )
)

;; Verify document hash integrity and proper format
(define-private (is-valid-document-hash (doc-hash (buff 32)))
  (is-eq (len doc-hash) min-document-hash-length)
)

;; Check verifier's maximum allowed verification tier authorization
(define-private (can-verify-tier (verifier principal) (tier uint))
  (match (map-get? authorized-verifiers { verifier-principal: verifier })
    verifier-data (>= (get max-tier-level verifier-data) tier)
    false
  )
)

;; Update platform-wide verification statistics after successful operation
(define-private (increment-verification-stats)
  (begin
    (var-set total-verified-users (+ (var-get total-verified-users) u1))
    (var-set last-config-update-block stacks-block-height)
  )
)

;; VERIFIER MANAGEMENT FUNCTIONS
;; Grant authorization credentials to new identity verifier
(define-public (authorize-verifier 
  (new-verifier principal) 
  (max-tier uint)
  (initial-reputation uint))
  (begin
    (asserts! (is-platform-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-principal new-verifier) ERR-INVALID-VERIFIER-CREDENTIALS)
    (asserts! (is-valid-tier max-tier) ERR-INVALID-COMPLIANCE-TIER)
    (asserts! (var-get platform-enabled) ERR-PLATFORM-DISABLED)
    (asserts! (<= initial-reputation u100) ERR-INVALID-VERIFIER-CREDENTIALS)
    
    (ok (map-set authorized-verifiers
      { verifier-principal: new-verifier }
      {
        is-active: true,
        authorized-at-block: stacks-block-height,
        max-tier-level: max-tier,
        total-verifications: u0,
        reputation-score: initial-reputation
      }
    ))
  )
)

;; Revoke verifier authorization credentials and disable access
(define-public (revoke-verifier (target-verifier principal))
  (begin
    (asserts! (is-platform-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-principal target-verifier) ERR-INVALID-VERIFIER-CREDENTIALS)
    (asserts! (var-get platform-enabled) ERR-PLATFORM-DISABLED)
    
    (match (map-get? authorized-verifiers { verifier-principal: target-verifier })
      verifier-data
        (ok (map-set authorized-verifiers
            { verifier-principal: target-verifier }
            (merge verifier-data 
              { 
                is-active: false,
                max-tier-level: u0
              }
            )
          ))
      ERR-INVALID-VERIFIER-CREDENTIALS
    )
  )
)

;; Update verifier reputation score based on performance metrics
(define-public (update-verifier-reputation 
  (target-verifier principal) 
  (new-reputation uint))
  (begin
    (asserts! (is-platform-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-principal target-verifier) ERR-INVALID-VERIFIER-CREDENTIALS)
    (asserts! (<= new-reputation u100) ERR-INVALID-VERIFIER-CREDENTIALS)
    
    (match (map-get? authorized-verifiers { verifier-principal: target-verifier })
      verifier-data
        (begin
          (map-set authorized-verifiers
            { verifier-principal: target-verifier }
            (merge verifier-data { reputation-score: new-reputation })
          )
          (ok new-reputation)
        )
      ERR-INVALID-VERIFIER-CREDENTIALS
    )
  )
)

;; IDENTITY VERIFICATION CORE FUNCTIONS
;; Process comprehensive identity verification request with full validation
(define-public (verify-user-identity 
  (user principal) 
  (requested-tier uint) 
  (doc-hash (buff 32)))
  (let
    (
      (verifier-data (unwrap! 
        (map-get? authorized-verifiers { verifier-principal: tx-sender })
        ERR-INSUFFICIENT-PRIVILEGES
      ))
      (expiration-block (calculate-expiration-block requested-tier))
      (current-block stacks-block-height)
    )
    
    (asserts! (is-valid-principal user) ERR-INVALID-VERIFIER-CREDENTIALS)
    (asserts! (var-get platform-enabled) ERR-PLATFORM-DISABLED)
    (asserts! (get is-active verifier-data) ERR-INSUFFICIENT-PRIVILEGES)
    (asserts! (is-valid-tier requested-tier) ERR-INVALID-COMPLIANCE-TIER)
    (asserts! (is-valid-document-hash doc-hash) ERR-INVALID-DOCUMENT-HASH)
    (asserts! (can-verify-tier tx-sender requested-tier) ERR-INSUFFICIENT-PRIVILEGES)
    
    ;; Validate existing verification status and prevent duplicate entries
    (match (map-get? user-verification-records { user-principal: user })
      existing-record
        (asserts! 
          (or 
            (< (get compliance-tier existing-record) requested-tier)
            (is-expired (get expiration-block existing-record))
            (not (get is-active existing-record))
          )
          ERR-VERIFICATION-ALREADY-EXISTS
        )
      true ;; No existing verification found, proceed with new verification
    )
    
    ;; Register document hash in integrity tracking registry system
    (map-set document-registry
      { document-hash: doc-hash }
      {
        user-principal: user,
        submission-block: current-block,
        is-verified: true,
        usage-count: u1
      }
    )
    
    ;; Create comprehensive identity verification credentials record
    (map-set user-verification-records
      { user-principal: user }
      {
        compliance-tier: requested-tier,
        verification-block: current-block,
        expiration-block: expiration-block,
        verifier-principal: tx-sender,
        document-hash: doc-hash,
        is-active: true,
        last-update-block: current-block,
        attempt-count: u1
      }
    )
    
    ;; Update verifier performance statistics and metrics
    (map-set authorized-verifiers
      { verifier-principal: tx-sender }
      (merge verifier-data 
        { 
          total-verifications: (+ (get total-verifications verifier-data) u1)
        }
      )
    )
    
    ;; Update platform-wide verification statistics
    (increment-verification-stats)
    
    (ok {
      verified-user: user,
      assigned-tier: requested-tier,
      expiration-block: expiration-block,
      verifier: tx-sender,
      verification-block: current-block
    })
  )
)

;; Suspend or reactivate identity verification status with proper authorization
(define-public (update-verification-status 
  (user principal) 
  (new-status bool))
  (let
    (
      (existing-record (unwrap! 
        (map-get? user-verification-records { user-principal: user })
        ERR-USER-NOT-REGISTERED
      ))
    )
    
    (asserts! (is-valid-principal user) ERR-INVALID-VERIFIER-CREDENTIALS)
    (asserts! (var-get platform-enabled) ERR-PLATFORM-DISABLED)
    (asserts! 
      (or 
        (is-platform-admin)
        (and
          (is-authorized-verifier tx-sender)
          (is-eq tx-sender (get verifier-principal existing-record))
        )
      )
      ERR-INSUFFICIENT-PRIVILEGES
    )
    
    (ok (map-set user-verification-records
      { user-principal: user }
      (merge existing-record 
        { 
          is-active: new-status,
          last-update-block: stacks-block-height
        }
      )
    ))
  )
)

;; Extend verification validity period for existing user identity
(define-public (extend-verification-period 
  (user principal) 
  (additional-blocks uint))
  (let
    (
      (existing-record (unwrap! 
        (map-get? user-verification-records { user-principal: user })
        ERR-USER-NOT-REGISTERED
      ))
      (new-expiration-block (+ (get expiration-block existing-record) additional-blocks))
    )
    
    (asserts! (is-valid-principal user) ERR-INVALID-VERIFIER-CREDENTIALS)
    (asserts! (var-get platform-enabled) ERR-PLATFORM-DISABLED)
    (asserts! (is-authorized-verifier tx-sender) ERR-INSUFFICIENT-PRIVILEGES)
    (asserts! (get is-active existing-record) ERR-VERIFICATION-NOT-ACTIVE)
    (asserts! (<= additional-blocks max-extension-period) ERR-EXTENSION-EXCEEDS-LIMIT)
    
    (ok (map-set user-verification-records
      { user-principal: user }
      (merge existing-record 
        { 
          expiration-block: new-expiration-block,
          last-update-block: stacks-block-height
        }
      )
    ))
  )
)

;; PLATFORM ADMINISTRATION FUNCTIONS
;; Control platform operational status (enable/disable all services)
(define-public (set-platform-status (new-status bool))
  (begin
    (asserts! (is-platform-admin) ERR-UNAUTHORIZED-ACCESS)
    (var-set platform-enabled new-status)
    (var-set last-config-update-block stacks-block-height)
    (ok new-status)
  )
)

;; Update standard verification duration for new identity verifications
(define-public (set-standard-duration (new-duration uint))
  (begin
    (asserts! (is-platform-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (> new-duration u0) ERR-INVALID-COMPLIANCE-TIER)
    (var-set standard-duration new-duration)
    (var-set last-config-update-block stacks-block-height)
    (ok new-duration)
  )
)

;; READ-ONLY QUERY FUNCTIONS
;; Retrieve comprehensive identity verification status and credentials
(define-read-only (get-user-verification (user principal))
  (map-get? user-verification-records { user-principal: user })
)

;; Verify if user identity meets minimum compliance requirements
(define-read-only (check-compliance-level 
  (user principal) 
  (min-tier uint))
  (match (map-get? user-verification-records { user-principal: user })
    verification-record
      (and
        (get is-active verification-record)
        (>= (get compliance-tier verification-record) min-tier)
        (< stacks-block-height (get expiration-block verification-record))
      )
    false
  )
)

;; Get authorized verifier credentials and current status information
(define-read-only (get-verifier-info (verifier principal))
  (map-get? authorized-verifiers { verifier-principal: verifier })
)

;; Retrieve compliance tier specifications and detailed requirements
(define-read-only (get-tier-requirements (tier uint))
  (map-get? tier-requirements { tier-level: tier })
)

;; Check current verification validity status for user identity
(define-read-only (is-verification-valid (user principal))
  (match (map-get? user-verification-records { user-principal: user })
    verification-record
      (and
        (get is-active verification-record)
        (< stacks-block-height (get expiration-block verification-record))
      )
    false
  )
)

;; Get comprehensive platform configuration information and statistics
(define-read-only (get-platform-info)
  {
    admin: contract-platform-admin,
    is-enabled: (var-get platform-enabled),
    standard-duration: (var-get standard-duration),
    total-users: (var-get total-verified-users),
    current-block: stacks-block-height,
    last-update: (var-get last-config-update-block)
  }
)

;; Generate detailed identity verification summary report with comprehensive data
(define-read-only (get-verification-summary (user principal))
  (match (map-get? user-verification-records { user-principal: user })
    verification-record
      (some {
        user: user,
        tier: (get compliance-tier verification-record),
        is-active: (get is-active verification-record),
        verification-block: (get verification-block verification-record),
        expiration-block: (get expiration-block verification-record),
        is-expired: (is-expired (get expiration-block verification-record)),
        verifier: (get verifier-principal verification-record),
        remaining-blocks: (if (> (get expiration-block verification-record) stacks-block-height)
                             (- (get expiration-block verification-record) stacks-block-height)
                             u0),
        last-update: (get last-update-block verification-record),
        attempts: (get attempt-count verification-record)
      })
    none
  )
)

;; Retrieve supporting document hash registry information and verification status
(define-read-only (get-document-info (doc-hash (buff 32)))
  (map-get? document-registry { document-hash: doc-hash })
)