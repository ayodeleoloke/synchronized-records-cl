;; synchronized-metadata
;; Error code definitions for operational failures
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_IDENTIFIER (err u303))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u304))
(define-constant ERR_UNAUTHORIZED_ACTION (err u305))
(define-constant ERR_COORDINATES_INVALID (err u306))
(define-constant ERR_OPERATION_PROHIBITED (err u307))
(define-constant ERR_PERMISSION_NOT_GRANTED (err u308))
(define-constant ERR_VALIDATION_ERROR (err u309))
(define-constant ERR_PRINCIPAL_INVALID (err u310))
(define-constant ERR_MONITOR_ALREADY_ACTIVE (err u311))
(define-constant ERR_MONITOR_NOT_FOUND (err u312))

;; Primary authority principal
(define-constant SYSTEM_AUTHORITY tx-sender)

;; Monotonically increasing record identifier
(define-data-var record-sequence uint u0)

;; Registry for storing record metadata
(define-map registry-records
  { record-id: uint }
  {
    descriptor: (string-ascii 64),
    controller: principal,
    magnitude: uint,
    initialization-height: uint,
    spatial-coords: (string-ascii 32),
    description-text: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Permission tracking for record access
(define-map access-permissions
  { record-id: uint, requester: principal }
  { 
    is-authorized: bool,
    authorized-by: principal,
    grant-height: uint
  }
)

;; Monitoring subscription registry
(define-map monitoring-registry
  { monitor: principal, target-record: uint }
  {
    initiated-at: uint,
    last-updated: uint
  }
)

;; Validates individual classification label format
(define-private (validate-label-format (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validates entire classification label collection
(define-private (validate-label-set (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter validate-label-format labels)) (len labels))
  )
)

;; Verifies record existence in registry
(define-private (record-exists? (id uint))
  (is-some (map-get? registry-records { record-id: id }))
)

;; Confirms caller is record controller
(define-private (is-controller? (id uint) (caller principal))
  (match (map-get? registry-records { record-id: id })
    record-data (is-eq (get controller record-data) caller)
    false
  )
)

;; Validates principal address format
(define-private (is-valid-principal? (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Checks if principal has access permission
(define-private (has-access-permission? (id uint) (caller principal))
  (match (map-get? access-permissions { record-id: id, requester: caller })
    permission-data (get is-authorized permission-data)
    false
  )
)

;; Verifies monitoring subscription status
(define-private (is-monitoring? (id uint) (caller principal))
  (is-some (map-get? monitoring-registry { monitor: caller, target-record: id }))
)

;; Read-only permission status query
(define-read-only (query-permission-status (id uint) (caller principal))
  (ok (has-access-permission? id caller))
)

;; Creates new record with metadata
(define-public (register-new-record (descriptor (string-ascii 64)) (magnitude uint) (coords (string-ascii 32)) 
                                    (description (string-ascii 128)) (labels (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get record-sequence) u1))
    )
    (asserts! (> (len descriptor) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len descriptor) u65) ERR_INVALID_IDENTIFIER)
    (asserts! (> magnitude u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< magnitude u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len coords) u0) ERR_COORDINATES_INVALID)
    (asserts! (< (len coords) u33) ERR_COORDINATES_INVALID)
    (asserts! (> (len description) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len description) u129) ERR_INVALID_IDENTIFIER)
    (asserts! (validate-label-set labels) ERR_INVALID_IDENTIFIER)

    (map-insert registry-records
      { record-id: next-id }
      {
        descriptor: descriptor,
        controller: tx-sender,
        magnitude: magnitude,
        initialization-height: block-height,
        spatial-coords: coords,
        description-text: description,
        classification-labels: labels
      }
    )
    (map-insert access-permissions
      { record-id: next-id, requester: tx-sender }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        grant-height: block-height
      }
    )
    (var-set record-sequence next-id)
    (ok next-id)
  )
)

;; Updates existing record metadata
(define-public (update-record-metadata (id uint) (new-descriptor (string-ascii 64)) (new-magnitude uint) 
                                       (new-coords (string-ascii 32)) (new-description (string-ascii 128)) 
                                       (new-labels (list 10 (string-ascii 32))))
  (let
    (
      (record-data (unwrap! (map-get? registry-records { record-id: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get controller record-data) tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len new-descriptor) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len new-descriptor) u65) ERR_INVALID_IDENTIFIER)
    (asserts! (> new-magnitude u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< new-magnitude u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len new-coords) u0) ERR_COORDINATES_INVALID)
    (asserts! (< (len new-coords) u33) ERR_COORDINATES_INVALID)
    (asserts! (> (len new-description) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len new-description) u129) ERR_INVALID_IDENTIFIER)
    (asserts! (validate-label-set new-labels) ERR_INVALID_IDENTIFIER)

    (map-set registry-records
      { record-id: id }
      (merge record-data { 
        descriptor: new-descriptor, 
        magnitude: new-magnitude, 
        spatial-coords: new-coords, 
        description-text: new-description, 
        classification-labels: new-labels 
      })
    )
    (ok true)
  )
)

;; Transfers record control to new principal
(define-public (transfer-control (id uint) (new-controller principal))
  (let
    (
      (record-data (unwrap! (map-get? registry-records { record-id: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-controller? id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq new-controller tx-sender)) ERR_VALIDATION_ERROR)
    (asserts! (is-valid-principal? new-controller) ERR_PRINCIPAL_INVALID)

    (map-set registry-records
      { record-id: id }
      (merge record-data { controller: new-controller })
    )
    (map-set access-permissions
      { record-id: id, requester: new-controller }
      {
        is-authorized: true,
        authorized-by: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Grants access permission to principal
(define-public (grant-access (id uint) (recipient principal))
  (let
    (
      (record-data (unwrap! (map-get? registry-records { record-id: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-controller? id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq recipient tx-sender)) ERR_VALIDATION_ERROR)

    (map-set access-permissions
      { record-id: id, requester: recipient }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Revokes access permission from principal
(define-public (revoke-access (id uint) (target principal))
  (let
    (
      (record-data (unwrap! (map-get? registry-records { record-id: id }) ERR_RECORD_NOT_FOUND))
      (permission-data (unwrap! (map-get? access-permissions { record-id: id, requester: target }) ERR_UNAUTHORIZED_ACTION))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-controller? id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq target tx-sender)) ERR_VALIDATION_ERROR)

    (map-delete access-permissions { record-id: id, requester: target })
    (if (is-monitoring? id target)
      (map-delete monitoring-registry { monitor: target, target-record: id })
      true
    )
    (ok true)
  )
)

;; Establishes monitoring subscription
(define-public (establish-monitoring (id uint))
  (let
    (
      (record-data (unwrap! (map-get? registry-records { record-id: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-access-permission? id tx-sender) ERR_PERMISSION_NOT_GRANTED)
    (asserts! (not (is-monitoring? id tx-sender)) ERR_MONITOR_ALREADY_ACTIVE)

    (map-insert monitoring-registry
      { monitor: tx-sender, target-record: id }
      {
        initiated-at: block-height,
        last-updated: block-height
      }
    )
    (ok true)
  )
)

;; Performs record integrity verification
(define-public (verify-record-integrity (id uint))
  (let
    (
      (record-data (unwrap! (map-get? registry-records { record-id: id }) ERR_RECORD_NOT_FOUND))
      (controller-permission (map-get? access-permissions { record-id: id, requester: (get controller record-data) }))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-controller? id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (is-some controller-permission) ERR_PERMISSION_NOT_GRANTED)
    (asserts! (and (> (len (get descriptor record-data)) u0) (< (len (get descriptor record-data)) u65)) ERR_INVALID_IDENTIFIER)
    (asserts! (and (> (get magnitude record-data) u0) (< (get magnitude record-data) u1000000000)) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (and (> (len (get spatial-coords record-data)) u0) (< (len (get spatial-coords record-data)) u33)) ERR_COORDINATES_INVALID)
    (asserts! (and (> (len (get description-text record-data)) u0) (< (len (get description-text record-data)) u129)) ERR_INVALID_IDENTIFIER)
    (asserts! (validate-label-set (get classification-labels record-data)) ERR_INVALID_IDENTIFIER)
    (ok true)
  )
)

;; Executes challenge verification protocol
(define-public (execute-challenge-protocol (id uint) (challenge-value uint) (operation-identifier (string-ascii 32)))
  (let
    (
      (record-data (unwrap! (map-get? registry-records { record-id: id }) ERR_RECORD_NOT_FOUND))
      (permission-data (unwrap! (map-get? access-permissions { record-id: id, requester: tx-sender }) ERR_PERMISSION_NOT_GRANTED))
      (computed-result (+ id block-height (get magnitude record-data)))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-access-permission? id tx-sender) ERR_PERMISSION_NOT_GRANTED)
    (asserts! (> (len operation-identifier) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len operation-identifier) u33) ERR_INVALID_IDENTIFIER)
    (asserts! (> challenge-value u0) ERR_VALIDATION_ERROR)
    (asserts! (is-eq (mod computed-result u1000) (mod challenge-value u1000)) ERR_VALIDATION_ERROR)

    (map-set access-permissions
      { record-id: id, requester: tx-sender }
      (merge permission-data { grant-height: block-height })
    )
    (ok computed-result)
  )
)

;; Logs operational activity
(define-public (log-operation (id uint) (operation-category (string-ascii 32)) (operation-notes (string-ascii 96)))
  (let
    (
      (record-data (unwrap! (map-get? registry-records { record-id: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-access-permission? id tx-sender) ERR_PERMISSION_NOT_GRANTED)
    (asserts! (> (len operation-category) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len operation-category) u33) ERR_INVALID_IDENTIFIER)
    (asserts! (> (len operation-notes) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len operation-notes) u97) ERR_INVALID_IDENTIFIER)

    (map-set access-permissions
      { record-id: id, requester: tx-sender }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        grant-height: block-height
      }
    )
    (ok block-height)
  )
)

;; Authority override for control transfer
(define-public (authority-override-control (id uint) (override-controller principal) (override-reason (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? registry-records { record-id: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SYSTEM_AUTHORITY) ERR_UNAUTHORIZED_ACTION)
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-valid-principal? override-controller) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len override-reason) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len override-reason) u65) ERR_INVALID_IDENTIFIER)
    (asserts! (not (is-eq override-controller (get controller record-data))) ERR_VALIDATION_ERROR)

    (map-set registry-records
      { record-id: id }
      (merge record-data { controller: override-controller })
    )
    (map-set access-permissions
      { record-id: id, requester: override-controller }
      {
        is-authorized: true,
        authorized-by: SYSTEM_AUTHORITY,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

