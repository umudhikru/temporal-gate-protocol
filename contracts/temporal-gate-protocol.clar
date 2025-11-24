;; Temporal-Gate-Apparatus
;; Error response definitions
(define-constant ERR_ENTRY_MISSING (err u301))
(define-constant ERR_ENTRY_EXISTS (err u302))
(define-constant ERR_INVALID_TEXT (err u303))
(define-constant ERR_NUMERIC_BOUNDS (err u304))
(define-constant ERR_ACCESS_DENIED (err u305))
(define-constant ERR_LOCATION_INVALID (err u306))
(define-constant ERR_OPERATION_FAILED (err u307))
(define-constant ERR_NO_RIGHTS (err u308))
(define-constant ERR_CHECK_FAILED (err u309))
(define-constant ERR_ADDRESS_INVALID (err u310))
(define-constant ERR_WATCHER_EXISTS (err u311))
(define-constant ERR_WATCHER_MISSING (err u312))

;; Contract deployer address
(define-constant DEPLOYER_ADDRESS tx-sender)

;; Counter for entry generation
(define-data-var entry-counter uint u0)

;; Storage for entry data
(define-map entry-storage
  { entry-identifier: uint }
  {
    entry-name: (string-ascii 64),
    owner-address: principal,
    value-amount: uint,
    creation-block: uint,
    location-data: (string-ascii 32),
    entry-notes: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)

;; Storage for access permissions
(define-map permission-storage
  { entry-identifier: uint, granted-address: principal }
  { 
    has-permission: bool,
    granter-address: principal,
    grant-block: uint
  }
)

;; Storage for monitoring subscriptions
(define-map monitor-storage
  { monitor-address: principal, tracked-entry: uint }
  {
    monitor-start: uint,
    monitor-last: uint
  }
)

;; Removes access permission from address
(define-public (remove-access (id uint) (target-address principal))
  (let
    (
      (entry-data (unwrap! (map-get? entry-storage { entry-identifier: id }) ERR_ENTRY_MISSING))
      (perm-data (unwrap! (map-get? permission-storage { entry-identifier: id, granted-address: target-address }) ERR_ACCESS_DENIED))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (is-entry-owner id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq target-address tx-sender)) ERR_CHECK_FAILED)

    (map-delete permission-storage { entry-identifier: id, granted-address: target-address })
    (if (is-being-monitored id target-address)
      (map-delete monitor-storage { monitor-address: target-address, tracked-entry: id })
      true
    )
    (ok true)
  )
)

;; Starts monitoring an entry
(define-public (start-monitoring (id uint))
  (let
    (
      (entry-data (unwrap! (map-get? entry-storage { entry-identifier: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (has-access-rights id tx-sender) ERR_NO_RIGHTS)
    (asserts! (not (is-being-monitored id tx-sender)) ERR_WATCHER_EXISTS)

    (map-insert monitor-storage
      { monitor-address: tx-sender, tracked-entry: id }
      {
        monitor-start: block-height,
        monitor-last: block-height
      }
    )
    (ok true)
  )
)

;; Validates entry integrity and structure
(define-public (verify-entry-integrity (id uint))
  (let
    (
      (entry-data (unwrap! (map-get? entry-storage { entry-identifier: id }) ERR_ENTRY_MISSING))
      (owner-perm (map-get? permission-storage { entry-identifier: id, granted-address: (get owner-address entry-data) }))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (is-entry-owner id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (is-some owner-perm) ERR_NO_RIGHTS)
    (asserts! (and (> (len (get entry-name entry-data)) u0) (< (len (get entry-name entry-data)) u65)) ERR_INVALID_TEXT)
    (asserts! (and (> (get value-amount entry-data) u0) (< (get value-amount entry-data) u1000000000)) ERR_NUMERIC_BOUNDS)
    (asserts! (and (> (len (get location-data entry-data)) u0) (< (len (get location-data entry-data)) u33)) ERR_LOCATION_INVALID)
    (asserts! (and (> (len (get entry-notes entry-data)) u0) (< (len (get entry-notes entry-data)) u129)) ERR_INVALID_TEXT)
    (asserts! (check-tags-valid (get tag-list entry-data)) ERR_INVALID_TEXT)
    (ok true)
  )
)

;; Executes challenge verification protocol
(define-public (verify-challenge (id uint) (challenge-input uint) (challenge-marker (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? entry-storage { entry-identifier: id }) ERR_ENTRY_MISSING))
      (perm-data (unwrap! (map-get? permission-storage { entry-identifier: id, granted-address: tx-sender }) ERR_NO_RIGHTS))
      (calculated-result (+ id block-height (get value-amount entry-data)))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (has-access-rights id tx-sender) ERR_NO_RIGHTS)
    (asserts! (> (len challenge-marker) u0) ERR_INVALID_TEXT)
    (asserts! (< (len challenge-marker) u33) ERR_INVALID_TEXT)
    (asserts! (> challenge-input u0) ERR_CHECK_FAILED)
    (asserts! (is-eq (mod calculated-result u1000) (mod challenge-input u1000)) ERR_CHECK_FAILED)

    (map-set permission-storage
      { entry-identifier: id, granted-address: tx-sender }
      (merge perm-data { grant-block: block-height })
    )
    (ok calculated-result)
  )
)

;; Records transaction event log
(define-public (record-event (id uint) (event-type (string-ascii 32)) (event-data (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? entry-storage { entry-identifier: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (has-access-rights id tx-sender) ERR_NO_RIGHTS)
    (asserts! (> (len event-type) u0) ERR_INVALID_TEXT)
    (asserts! (< (len event-type) u33) ERR_INVALID_TEXT)
    (asserts! (> (len event-data) u0) ERR_INVALID_TEXT)
    (asserts! (< (len event-data) u97) ERR_INVALID_TEXT)

    (map-set permission-storage
      { entry-identifier: id, granted-address: tx-sender }
      { 
        has-permission: true,
        granter-address: tx-sender,
        grant-block: block-height
      }
    )
    (ok block-height)
  )
)


;; Validates individual tag format
(define-private (check-tag-valid (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validates complete tag list
(define-private (check-tags-valid (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter check-tag-valid tags)) (len tags))
  )
)

;; Checks if entry exists in storage
(define-private (does-entry-exist (id uint))
  (is-some (map-get? entry-storage { entry-identifier: id }))
)

;; Verifies owner of entry
(define-private (is-entry-owner (id uint) (addr principal))
  (match (map-get? entry-storage { entry-identifier: id })
    entry-data (is-eq (get owner-address entry-data) addr)
    false
  )
)

;; Checks if address is valid principal
(define-private (is-valid-address (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Verifies permission status for address
(define-private (has-access-rights (id uint) (addr principal))
  (match (map-get? permission-storage { entry-identifier: id, granted-address: addr })
    perm-data (get has-permission perm-data)
    false
  )
)

;; Checks if monitoring is active
(define-private (is-being-monitored (id uint) (addr principal))
  (is-some (map-get? monitor-storage { monitor-address: addr, tracked-entry: id }))
)

;; Public function to query permission status
(define-read-only (get-permission-status (id uint) (addr principal))
  (ok (has-access-rights id addr))
)

;; Creates new entry in the system
(define-public (create-new-entry (name (string-ascii 64)) (amount uint) (location (string-ascii 32)) 
                                  (notes (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-id (+ (var-get entry-counter) u1))
    )
    (asserts! (> (len name) u0) ERR_INVALID_TEXT)
    (asserts! (< (len name) u65) ERR_INVALID_TEXT)
    (asserts! (> amount u0) ERR_NUMERIC_BOUNDS)
    (asserts! (< amount u1000000000) ERR_NUMERIC_BOUNDS)
    (asserts! (> (len location) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len location) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len notes) u0) ERR_INVALID_TEXT)
    (asserts! (< (len notes) u129) ERR_INVALID_TEXT)
    (asserts! (check-tags-valid tags) ERR_INVALID_TEXT)

    (map-insert entry-storage
      { entry-identifier: new-id }
      {
        entry-name: name,
        owner-address: tx-sender,
        value-amount: amount,
        creation-block: block-height,
        location-data: location,
        entry-notes: notes,
        tag-list: tags
      }
    )
    (map-insert permission-storage
      { entry-identifier: new-id, granted-address: tx-sender }
      { 
        has-permission: true,
        granter-address: tx-sender,
        grant-block: block-height
      }
    )
    (var-set entry-counter new-id)
    (ok new-id)
  )
)

;; Updates existing entry data
(define-public (update-entry-data (id uint) (new-name (string-ascii 64)) (new-amount uint) 
                                 (new-location (string-ascii 32)) (new-notes (string-ascii 128)) 
                                 (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (entry-data (unwrap! (map-get? entry-storage { entry-identifier: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get owner-address entry-data) tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len new-name) u0) ERR_INVALID_TEXT)
    (asserts! (< (len new-name) u65) ERR_INVALID_TEXT)
    (asserts! (> new-amount u0) ERR_NUMERIC_BOUNDS)
    (asserts! (< new-amount u1000000000) ERR_NUMERIC_BOUNDS)
    (asserts! (> (len new-location) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len new-location) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len new-notes) u0) ERR_INVALID_TEXT)
    (asserts! (< (len new-notes) u129) ERR_INVALID_TEXT)
    (asserts! (check-tags-valid new-tags) ERR_INVALID_TEXT)

    (map-set entry-storage
      { entry-identifier: id }
      (merge entry-data { 
        entry-name: new-name, 
        value-amount: new-amount, 
        location-data: new-location, 
        entry-notes: new-notes, 
        tag-list: new-tags 
      })
    )
    (ok true)
  )
)

;; Transfers ownership to new address
(define-public (change-owner (id uint) (new-owner principal))
  (let
    (
      (entry-data (unwrap! (map-get? entry-storage { entry-identifier: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (is-entry-owner id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_CHECK_FAILED)
    (asserts! (is-valid-address new-owner) ERR_ADDRESS_INVALID)

    (map-set entry-storage
      { entry-identifier: id }
      (merge entry-data { owner-address: new-owner })
    )
    (map-set permission-storage
      { entry-identifier: id, granted-address: new-owner }
      {
        has-permission: true,
        granter-address: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Provides access permission to address
(define-public (provide-access (id uint) (target-address principal))
  (let
    (
      (entry-data (unwrap! (map-get? entry-storage { entry-identifier: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (is-entry-owner id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq target-address tx-sender)) ERR_CHECK_FAILED)

    (map-set permission-storage
      { entry-identifier: id, granted-address: target-address }
      { 
        has-permission: true,
        granter-address: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Executes administrative control override
(define-public (admin-override (id uint) (new-admin principal) (reason (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? entry-storage { entry-identifier: id }) ERR_ENTRY_MISSING))
    )
    (asserts! (is-eq tx-sender DEPLOYER_ADDRESS) ERR_ACCESS_DENIED)
    (asserts! (does-entry-exist id) ERR_ENTRY_MISSING)
    (asserts! (is-valid-address new-admin) ERR_ADDRESS_INVALID)
    (asserts! (> (len reason) u0) ERR_INVALID_TEXT)
    (asserts! (< (len reason) u65) ERR_INVALID_TEXT)
    (asserts! (not (is-eq new-admin (get owner-address entry-data))) ERR_CHECK_FAILED)

    (map-set entry-storage
      { entry-identifier: id }
      (merge entry-data { owner-address: new-admin })
    )
    (map-set permission-storage
      { entry-identifier: id, granted-address: new-admin }
      {
        has-permission: true,
        granter-address: DEPLOYER_ADDRESS,
        grant-block: block-height
      }
    )
    (ok true)
  )
)


