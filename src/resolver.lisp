(in-package #:dns-backend-dot)

;;;; DNS over TLS (RFC 7858): queries go to port 853 over TLS, framed as on
;;;; TCP (two-octet length, RFC 1035 §4.2.2). One connection per server is
;;;; kept and reused (RFC 7766 §6.2.1); queries on it are pipelined and the
;;;; answers matched by id, in whatever order they come (RFC 7858 §3.3).
;;;; Failover, retries, the search list, padding and the privacy modes are
;;;; dns-protocol's SERVER-RESOLVER.

;;; --- servers ------------------------------------------------------------------

(defclass dot-server ()
  ((name :initarg :name :reader dot-server-name
         :documentation "The authentication name: sent as SNI and checked
against the certificate (RFC 8310 §8). Dialled when there are no ADDRESSES.")
   (port :initarg :port :initform 853 :reader dot-server-port)
   (addresses :initarg :addresses :initform '() :reader dot-server-addresses
              :documentation "Bootstrap IP addresses to dial instead of
resolving NAME, so the resolver's own name needs no plain DNS lookup.")
   (pins :initarg :pins :initform '() :reader dot-server-pins
         :documentation "SPKI SHA-256 pins (base64); the key must be one of them."))
  (:documentation "One DNS over TLS server."))

(defmethod print-object ((s dot-server) stream)
  (print-unreadable-object (s stream :type t)
    (format stream "~a:~d~@[ via ~{~a~^, ~}~]" (dot-server-name s) (dot-server-port s)
            (dot-server-addresses s))))

(defun make-dot-server (name &key (port 853) addresses pins)
  "A DOT-SERVER for authentication NAME (\"dns.quad9.net\"), dialled at
ADDRESSES (\"9.9.9.9\" …) when given."
  (check-type name string)
  (make-instance 'dot-server :name name :port port
                             :addresses (if (listp addresses) addresses (list addresses))
                             :pins (if (listp pins) pins (list pins))))

(defun %server (spec)
  (etypecase spec
    (dot-server spec)
    (string (make-dot-server spec))
    (cons (apply #'make-dot-server spec))))

;;; --- connections ----------------------------------------------------------------

(defstruct (dot-connection (:conc-name dc-))
  tls                                   ; io-socket tls-stream
  (lock (bt:make-lock "dot connection"))
  (cv (bt:make-condition-variable))
  (write-lock (bt:make-lock "dot write"))
  (responses (make-hash-table))         ; id → response read for another waiter
  (pending (make-hash-table))           ; ids in flight
  (reading nil)                         ; a thread is reading a frame
  (dead nil)                            ; a condition, once the connection broke
  (authenticated t))

(defclass dot-resolver (server-resolver)
  ((ca-file :initarg :ca-file :initform nil :reader dot-resolver-ca-file
            :documentation "PEM file of the CAs to trust; NIL: the OS store.")
   (certificate :initarg :certificate :initform nil
                :documentation "Client certificate file (mutual TLS).")
   (key :initarg :key :initform nil :documentation "Its private key file.")
   (password :initarg :password :initform nil)
   (context :initform nil :accessor %context)
   (connections :initform '() :accessor %connections
                :documentation "Alist server → DOT-CONNECTION.")
   (lock :initform (bt:make-lock "dot resolver") :reader %lock))
  (:default-initargs :padding 128)
  (:documentation "DNS over TLS resolver (RFC 7858)."))

(defun make-dot-resolver (servers &rest keys &key ca-file certificate key password pins
                                                  (padding 128) (privacy :strict) fallback
                                                  (timeout 5) (attempts 2) lifetime rotate
                                                  search (ndots 1))
  "A DOT-RESOLVER over SERVERS, each a name (\"dns.quad9.net\"), a list
(name :addresses (\"9.9.9.9\") :port 853 :pins (\"base64\")) or a
DOT-SERVER. PINS applies to servers without pins of their own.
CA-FILE: trust these CAs instead of the OS store. CERTIFICATE / KEY /
PASSWORD: a client certificate. PADDING: block size for queries (RFC 8467;
NIL: none). PRIVACY :STRICT (default) or :OPPORTUNISTIC with an optional
plain FALLBACK resolver (see SERVER-RESOLVER)."
  (declare (ignore padding privacy fallback timeout attempts lifetime rotate search ndots))
  (let ((servers (mapcar (lambda (spec)
                           (let ((s (%server spec)))
                             (if (and pins (null (dot-server-pins s)))
                                 (make-dot-server (dot-server-name s)
                                                  :port (dot-server-port s)
                                                  :addresses (dot-server-addresses s)
                                                  :pins pins)
                                 s)))
                         (if (listp servers) servers (list servers)))))
    (apply #'make-instance 'dot-resolver
           :servers servers :ca-file ca-file :certificate certificate :key key
           :password password
           (loop for (k v) on keys by #'cddr
                 unless (member k '(:ca-file :certificate :key :password :pins))
                   append (list k v)))))

(defun close-dot-resolver (resolver)
  "Close RESOLVER's connections and free its TLS context."
  (let ((conns (bt:with-lock-held ((%lock resolver))
                 (prog1 (mapcar #'cdr (%connections resolver))
                   (setf (%connections resolver) '())))))
    (dolist (c conns) (%kill c (make-condition 'dns-transport-error :message "resolver closed"))))
  (let ((ctx (%context resolver)))
    (when ctx
      (setf (%context resolver) nil)
      (cl+ssl:ssl-ctx-free ctx)))
  resolver)

(defun %ssl-context (resolver)
  "The resolver's SSL_CTX: its CA file, else the OS store (cl-stack-ssl).
OpenSSL does not stop the handshake on a bad chain (verify mode none);
cl+ssl checks chain and name right after it when authenticating, so an
opportunistic retry can go on without the check."
  (bt:with-lock-held ((%lock resolver))
    (or (%context resolver)
        (setf (%context resolver)
              (let* ((ca (dot-resolver-ca-file resolver))
                     (ctx (cl+ssl:make-context
                           :verify-mode cl+ssl:+ssl-verify-none+
                           :verify-location (if ca (namestring ca) :default))))
                (unless ca
                  (cl-stack-ssl:ssl-ctx-use-system-cert-store ctx))
                (cl-stack-ssl:apply-tls-defaults :context ctx)
                ctx)))))

(defun %peer-der (ssl-stream)
  "DER octets of the certificate the server sent."
  (let ((x509 (cl+ssl:ssl-stream-x509-certificate ssl-stream)))
    (when (or (null x509) (cffi:null-pointer-p x509))
      (error 'dns-tls-authentication-error :message "the server sent no certificate"))
    (unwind-protect
         (let ((len (cffi:foreign-funcall "i2d_X509" :pointer x509 :pointer (cffi:null-pointer) :int)))
           (cffi:with-foreign-objects ((buf :uint8 len) (pp :pointer))
             (setf (cffi:mem-ref pp :pointer) buf)
             (cffi:foreign-funcall "i2d_X509" :pointer x509 :pointer pp :int)
             (let ((der (make-array len :element-type '(unsigned-byte 8))))
               (dotimes (i len der)
                 (setf (aref der i) (cffi:mem-aref buf :uint8 i))))))
      (cffi:foreign-funcall "X509_free" :pointer x509 :void))))

(defun %check-pins (server ssl-stream)
  (let ((pins (dot-server-pins server)))
    (when pins
      (let ((actual (certificate-der-spki-pin (%peer-der ssl-stream))))
        (unless (member actual pins :test #'string=)
          (error 'dns-tls-pin-error :server server :pins pins :actual actual))))))

(defun %dial (resolver server authenticate timeout)
  "A new TLS connection to SERVER → DOT-CONNECTION. Signals DNS-TIMEOUT,
DNS-TLS-AUTHENTICATION-ERROR (DNS-TLS-PIN-ERROR), DNS-TLS-ERROR or
DNS-TRANSPORT-ERROR."
  (let ((targets (or (dot-server-addresses server) (list (dot-server-name server))))
        (failure nil))
    (dolist (target targets)
      (let ((raw nil) (ssl nil) (ok nil))
        (unwind-protect
             (handler-case
                 (io-socket:with-io-deadline (timeout)
                   (setf raw (io-socket:socket-connect target (dot-server-port server)
                                                       :connect-timeout timeout))
                   (flet ((handshake ()
                            (with-slots (certificate key password) resolver
                              (cl+ssl:make-ssl-client-stream
                               (io-socket:deadline-stream-fd raw)
                               :hostname (dot-server-name server)
                               :verify (if authenticate :required nil)
                               :certificate (and certificate (namestring certificate))
                               :key (and key (namestring key))
                               :password password))))
                     (setf ssl (cl+ssl:with-global-context ((%ssl-context resolver))
                                 (handshake))))
                   (when authenticate
                     (%check-pins server ssl))
                   (let ((tls (io-socket:wrap-tls ssl raw)))
                     (setf ok t)
                     (return-from %dial
                       (make-dot-connection :tls tls :authenticated authenticate))))
               (dns-error (e) (setf failure e))
               (io-socket:io-timeout (e)
                 (setf failure (make-condition 'dns-timeout :seconds timeout :cause e)))
               (cl+ssl:ssl-error-verify (e)
                 (setf failure (make-condition 'dns-tls-authentication-error
                                               :server server :cause e
                                               :message "certificate not trusted")))
               (cl+ssl::hostname-verification-error (e)
                 (setf failure (make-condition 'dns-tls-authentication-error
                                               :server server :cause e
                                               :message "certificate is not for this name")))
               (cl+ssl::server-certificate-missing (e)
                 (setf failure (make-condition 'dns-tls-authentication-error
                                               :server server :cause e
                                               :message "the server sent no certificate")))
               (cl+ssl::cl+ssl-error (e)
                 (setf failure (make-condition 'dns-tls-error :server server :cause e
                                                              :message "TLS handshake failed")))
               (io-protocol:io-error (e)
                 (setf failure (make-condition 'dns-transport-error :server server :cause e
                                                                    :message "connection failed"))))
          (unless ok
            (when ssl (ignore-errors (close ssl)))
            (when raw (ignore-errors (close raw :abort t)))))))
    (error failure)))

(defun %kill (conn condition)
  "Mark CONN broken with CONDITION, wake its waiters, close it."
  (bt:with-lock-held ((dc-lock conn))
    (unless (dc-dead conn)
      (setf (dc-dead conn) condition))
    (bt:condition-notify (dc-cv conn)))
  (ignore-errors (close (dc-tls conn) :abort t)))

(defun %connection (resolver server authenticate timeout)
  "A live connection to SERVER → (values connection fresh-p)."
  (let ((existing (bt:with-lock-held ((%lock resolver))
                    (cdr (assoc server (%connections resolver))))))
    (if (and existing (not (dc-dead existing))
             (or (dc-authenticated existing) (not authenticate)))
        (values existing nil)
        (let ((conn (%dial resolver server authenticate timeout)))
          (bt:with-lock-held ((%lock resolver))
            (let ((cell (assoc server (%connections resolver))))
              (if cell
                  (setf (cdr cell) conn)
                  (push (cons server conn) (%connections resolver)))))
          (when existing (%kill existing (make-condition 'dns-transport-error :message "replaced")))
          (values conn t)))))

(defun %u16 (n)
  (make-array 2 :element-type '(unsigned-byte 8)
                :initial-contents (list (ldb (byte 8 8) n) (ldb (byte 8 0) n))))

(defun %read-exactly (stream n)
  (let* ((buf (make-array n :element-type '(unsigned-byte 8)))
         (got (read-sequence buf stream)))
    (unless (= got n)
      (error 'dns-transport-error :message "the server closed the connection"))
    buf))

(defun %matches-p (query response)
  (and (dns-message-qr response)
       (let ((q (dns-message-questions query)) (r (dns-message-questions response)))
         (or (null r)
             (and (= (length q) (length r))
                  (every (lambda (a b)
                           (and (name-equal (dns-question-name a) (dns-question-name b))
                                (eql (dns-question-type a) (dns-question-type b))))
                         q r))))))

(defun %send (conn query)
  "Give QUERY a fresh id on CONN, write it → the sent message."
  (let ((q (copy-dns-message query)))
    (bt:with-lock-held ((dc-lock conn))
      (loop for id = (random 65536 (load-time-value (make-random-state t)))
            unless (gethash id (dc-pending conn))
              do (setf (dns-message-id q) id
                       (gethash id (dc-pending conn)) t)
                 (return)))
    (let ((wire (encode-message q)))
      (bt:with-lock-held ((dc-write-lock conn))
        (write-sequence (%u16 (length wire)) (dc-tls conn))
        (write-sequence wire (dc-tls conn))
        (finish-output (dc-tls conn))))
    q))

(defun %read-one (conn)
  "Read one framed message from CONN and file it under its id."
  (let* ((head (%read-exactly (dc-tls conn) 2))
         (body (%read-exactly (dc-tls conn) (logior (ash (aref head 0) 8) (aref head 1))))
         (message (decode-message body)))
    (bt:with-lock-held ((dc-lock conn))
      (when (gethash (dns-message-id message) (dc-pending conn))
        (setf (gethash (dns-message-id message) (dc-responses conn)) message)))))

(defun %await (conn sent deadline)
  "Wait for the answer to SENT on CONN; one waiter at a time reads frames for
everyone (RFC 7858 §3.3: answers may come in any order)."
  (let ((id (dns-message-id sent)))
    (loop
      (let ((reader nil))
        (bt:with-lock-held ((dc-lock conn))
          (let ((response (gethash id (dc-responses conn))))
            (when response
              (remhash id (dc-responses conn))
              (remhash id (dc-pending conn))
              (return response)))
          (when (dc-dead conn)
            (remhash id (dc-pending conn))
            (error (dc-dead conn)))
          (let ((left (/ (- deadline (get-internal-real-time)) internal-time-units-per-second)))
            (when (<= left 0)
              (remhash id (dc-pending conn))
              (error 'dns-timeout :seconds nil))
            (if (dc-reading conn)
                (bt:condition-wait (dc-cv conn) (dc-lock conn) :timeout left)
                (setf (dc-reading conn) t reader t))))
        (when reader
          (unwind-protect
               (handler-case
                   (io-socket:with-io-deadline ((max 0.001 (/ (- deadline (get-internal-real-time))
                                                              internal-time-units-per-second)))
                     (%read-one conn))
                 ;; a frame cut by the deadline leaves the stream mid-message
                 (io-socket:io-timeout (e)
                   (%kill conn (make-condition 'dns-timeout :cause e)))
                 (dns-error (e) (%kill conn e))
                 (io-protocol:io-error (e)
                   (%kill conn (make-condition 'dns-transport-error :cause e
                                                                    :message "connection lost")))
                 (stream-error (e)
                   (%kill conn (make-condition 'dns-transport-error :cause e
                                                                    :message "connection lost"))))
            (bt:with-lock-held ((dc-lock conn))
              (setf (dc-reading conn) nil)
              (bt:condition-notify (dc-cv conn)))))))))

(defun %notify-all (conn)
  (bt:with-lock-held ((dc-lock conn))
    (bt:condition-notify (dc-cv conn))))

(defun %exchange-on (conn queries timeout)
  "Send every query on CONN, then collect the answers → responses, in order."
  (let* ((deadline (+ (get-internal-real-time) (round (* timeout internal-time-units-per-second))))
         (sent (handler-case (mapcar (lambda (q) (%send conn q)) queries)
                 (io-protocol:io-error (e)
                   (%kill conn (make-condition 'dns-transport-error :cause e
                                                                    :message "write failed"))
                   (error (dc-dead conn)))
                 (stream-error (e)
                   (%kill conn (make-condition 'dns-transport-error :cause e
                                                                    :message "write failed"))
                   (error (dc-dead conn))))))
    (prog1 (mapcar (lambda (query s)
                     (let ((response (%await conn s deadline)))
                       (unless (%matches-p s response)
                         (error 'dns-format-error :message "response does not match the query"))
                       ;; the caller's id back
                       (setf (dns-message-id response) (dns-message-id query))
                       response))
                   queries sent)
      (%notify-all conn))))

(defun %exchange (resolver server queries timeout authenticate)
  "QUERIES over a connection to SERVER; a reused connection the server closed
in the meantime (RFC 7766 idle timeout) is redialled once."
  (loop for tries from 0
        do (multiple-value-bind (conn fresh) (%connection resolver server authenticate timeout)
             (handler-case (return (%exchange-on conn queries timeout))
               (dns-transport-error (e)
                 (when (or fresh (plusp tries))
                   (error e)))))))

(defmethod resolver-exchange ((r dot-resolver) server query &key timeout (authenticate t))
  (first (%exchange r server (list query) (or timeout (resolver-timeout r)) authenticate)))

(defun query-pipelined (resolver queries &key (server (first (resolver-servers resolver)))
                                               (timeout (resolver-timeout resolver)))
  "Send QUERIES (DNS-MESSAGEs) to SERVER on one connection before reading any
answer (RFC 7858 §3.3 pipelining) → the responses, in the order of QUERIES.
Padded as the resolver pads; no failover."
  (let ((block (resolver-padding resolver)))
    (%exchange resolver server
               (if block (mapcar (lambda (q) (pad-message q :block block)) queries) queries)
               timeout t)))
