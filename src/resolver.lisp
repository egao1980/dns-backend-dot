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
         :documentation "SPKI SHA-256 pins (base64); the key must be one of them.")
   (certificate-address :initarg :certificate-address :initform nil
                        :reader dot-server-certificate-address
                        :documentation "An IP address (text) the certificate must
also list as an IP address entry, NAME still checked: the plain resolver's IP
of a verified DDR designation (RFC 9462 §4.2). NIL: no such check."))
  (:documentation "One DNS over TLS server."))

(defmethod print-object ((s dot-server) stream)
  (print-unreadable-object (s stream :type t)
    (format stream "~a:~d~@[ via ~{~a~^, ~}~]" (dot-server-name s) (dot-server-port s)
            (dot-server-addresses s))))

(defun make-dot-server (name &key (port 853) addresses pins certificate-address)
  "A DOT-SERVER for authentication NAME (\"dns.quad9.net\"), dialled at
ADDRESSES (\"9.9.9.9\" …) when given. CERTIFICATE-ADDRESS: an IP address the
certificate must list too (see DOT-SERVER-CERTIFICATE-ADDRESS)."
  (check-type name string)
  (check-type certificate-address (or null string))
  (make-instance 'dot-server :name name :port port
                             :addresses (if (listp addresses) addresses (list addresses))
                             :pins (if (listp pins) pins (list pins))
                             :certificate-address certificate-address))

(defun %server (spec)
  (etypecase spec
    (dot-server spec)
    (string (make-dot-server spec))
    (cons (apply #'make-dot-server spec))))

;;; --- connections ----------------------------------------------------------------

(defstruct (dot-connection (:conc-name dc-))
  tls                                   ; io-socket tls-stream
  (lock (concurrency-protocol:make-lock :name "dot connection"))
  (cv (concurrency-protocol:make-condition-variable :name "dot connection"))
  (write-lock (concurrency-protocol:make-lock :name "dot write"))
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
   (lock :initform (concurrency-protocol:make-lock :name "dot resolver") :reader %lock))
  (:default-initargs :padding 128)
  (:documentation "DNS over TLS resolver (RFC 7858)."))

(defun make-dot-resolver (servers &rest keys &key ca-file certificate key password pins
                                                  (padding 128) (privacy :strict) fallback
                                                  (timeout 5) (attempts 2) lifetime rotate
                                                  search (ndots 1) cache)
  "A DOT-RESOLVER over SERVERS, each a name (\"dns.quad9.net\"), a list
(name :addresses (\"9.9.9.9\") :port 853 :pins (\"base64\")) or a
DOT-SERVER. PINS applies to servers without pins of their own.
CA-FILE: trust these CAs instead of the OS store. CERTIFICATE / KEY /
PASSWORD: a client certificate. PADDING: block size for queries (RFC 8467;
NIL: none). PRIVACY :STRICT (default) or :OPPORTUNISTIC with an optional
plain FALLBACK resolver (see SERVER-RESOLVER). CACHE: NIL (default), T (a
fresh DNS-CACHE) or a DNS-CACHE to share."
  (declare (ignore padding privacy fallback timeout attempts lifetime rotate search ndots cache))
  (let ((servers (mapcar (lambda (spec)
                           (let ((s (%server spec)))
                             (if (and pins (null (dot-server-pins s)))
                                 (make-dot-server (dot-server-name s)
                                                  :port (dot-server-port s)
                                                  :addresses (dot-server-addresses s)
                                                  :pins pins
                                                  :certificate-address (dot-server-certificate-address s))
                                 s)))
                         (if (listp servers) servers (list servers)))))
    (apply #'make-instance 'dot-resolver
           :servers servers :ca-file ca-file :certificate certificate :key key
           :password password
           (loop for (k v) on keys by #'cddr
                 unless (member k '(:ca-file :certificate :key :password :pins))
                   append (list k v)))))

(defmethod make-designated-resolver ((d dot-designation) &rest keys &key privacy
                                     &allow-other-keys)
  "A DOT-RESOLVER for D (RFC 9462): DESIGNATION-TARGET as the name, its port
and addresses. :VERIFIED: privacy :STRICT whatever PRIVACY says, and the
certificate must list DESIGNATION-RESOLVER-ADDRESS. :OPPORTUNISTIC: privacy
:OPPORTUNISTIC, same checks, a DNS-PRIVACY-DOWNGRADE when they fail. Other
KEYS go to MAKE-DOT-RESOLVER."
  (declare (ignore privacy))
  (let ((server (make-dot-server (designation-target d)
                                 :port (designation-port d)
                                 :addresses (mapcar #'ip-protocol:ip-string
                                                    (designation-addresses d))
                                 :certificate-address (ip-protocol:ip-string
                                                       (designation-resolver-address d)))))
    (apply #'make-dot-resolver (list server)
           :privacy (ecase (designation-mode d)
                      (:verified :strict)
                      (:opportunistic :opportunistic))
           (loop for (k v) on keys by #'cddr
                 unless (eq k :privacy) append (list k v)))))

(defun close-dot-resolver (resolver)
  "Close RESOLVER's connections and free its TLS context."
  (let ((conns (concurrency-protocol:with-lock ((%lock resolver))
                 (prog1 (mapcar #'cdr (%connections resolver))
                   (setf (%connections resolver) '())))))
    (dolist (c conns) (%kill c (make-condition 'dns-transport-error :message "resolver closed"))))
  (let ((ctx (%context resolver)))
    (when ctx
      (setf (%context resolver) nil)
      (cl+ssl:ssl-ctx-free ctx)))
  resolver)

(defun dot-resolver-in-flight (resolver)
  "The number of queries RESOLVER has sent on its open connections and not yet
handed back, answered or not (0 when idle)."
  (let ((conns (concurrency-protocol:with-lock ((%lock resolver))
                 (mapcar #'cdr (%connections resolver)))))
    (loop for c in conns
          sum (concurrency-protocol:with-lock ((dc-lock c))
                (+ (hash-table-count (dc-pending c))
                   (loop for id being the hash-keys of (dc-responses c)
                         count (not (gethash id (dc-pending c)))))))))

(defun %ssl-context (resolver)
  "The resolver's SSL_CTX: its CA file, else the OS store (cl-stack-ssl).
OpenSSL does not stop the handshake on a bad chain (verify mode none);
%AUTHENTICATE checks chain and name right after it when authenticating, so an
opportunistic retry can go on without the check."
  (concurrency-protocol:with-lock ((%lock resolver))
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

(defun %authenticate (server ssl-stream)
  "Check SERVER's certificate on SSL-STREAM as cl+ssl's :verify :required
would (cl-stack-ssl:ssl-verify-peer: present, chain, name), then that it lists
SERVER's certificate address if it has one, then its pins.
Signals DNS-TLS-AUTHENTICATION-ERROR or DNS-TLS-PIN-ERROR."
  (let* ((ssl (cl-stack-ssl:ssl-stream-handle ssl-stream))
         (der (cl-stack-ssl:ssl-peer-certificate ssl))
         (ip (dot-server-certificate-address server)))
    (unless der
      (error 'dns-tls-authentication-error :server server
                                           :message "the server sent no certificate"))
    (handler-case (cl-stack-ssl:ssl-verify-peer ssl (dot-server-name server))
      (cl-stack-ssl:ssl-verify-error (e)
        (error 'dns-tls-authentication-error
               :server server :cause e
               :message (if (cl-stack-ssl:ssl-verify-error-code e)
                            "certificate not trusted"
                            "certificate is not for this name"))))
    (when ip
      (handler-case (cl-stack-ssl:ssl-verify-peer ssl ip)
        (cl-stack-ssl:ssl-verify-error (e)
          (error 'dns-tls-authentication-error
                 :server server :cause e
                 :message (format nil "certificate does not list ~A" ip)))))
    (%check-pins server der)))

(defun %check-pins (server der)
  "Signal DNS-TLS-PIN-ERROR unless DER, the server's certificate, has one of
SERVER's pins (when it has any)."
  (let ((pins (dot-server-pins server)))
    (when pins
      (let ((actual (certificate-der-spki-pin der)))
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
                            ;; cl+ssl on the descriptor where RAW has one (SBCL sockets), else
                            ;; on RAW through cl+ssl's Lisp BIO (other Lisps): io-socket's WRAP-TLS
                            (with-slots (certificate key password) resolver
                              (let ((fd (io-socket:deadline-stream-fd raw))
                                    (options (list :hostname (dot-server-name server)
                                                   ;; checked by %authenticate, with cl-stack-ssl
                                                   :verify nil
                                                   :certificate (and certificate (namestring certificate))
                                                   :key (and key (namestring key))
                                                   :password password)))
                                (if fd
                                    (apply #'cl+ssl:make-ssl-client-stream fd options)
                                    (io-socket:with-tls-io
                                        (apply #'cl+ssl:make-ssl-client-stream raw :unwrap-stream-p nil
                                               options)))))))
                     (setf ssl (cl+ssl:with-global-context ((%ssl-context resolver))
                                 (handshake))))
                   (when authenticate
                     (%authenticate server ssl))
                   (let ((tls (io-socket:wrap-tls ssl raw)))
                     (setf ok t)
                     (return-from %dial
                       (make-dot-connection :tls tls :authenticated authenticate))))
               (dns-error (e) (setf failure e))
               (io-socket:io-timeout (e)
                 (setf failure (make-condition 'dns-timeout :seconds timeout :cause e)))
               ((or cl-stack-ssl:cl+ssl-error cl-stack-ssl:ssl-io-error) (e)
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
  "Mark CONN broken with CONDITION, wake all its waiters, close it."
  (concurrency-protocol:with-lock ((dc-lock conn))
    (unless (dc-dead conn)
      (setf (dc-dead conn) condition))
    (concurrency-protocol:condition-broadcast (dc-cv conn)))
  (ignore-errors (close (dc-tls conn) :abort t)))

(defun %connection (resolver server authenticate timeout)
  "A live connection to SERVER → (values connection fresh-p)."
  (let ((existing (concurrency-protocol:with-lock ((%lock resolver))
                    (cdr (assoc server (%connections resolver))))))
    (if (and existing (not (dc-dead existing))
             (or (dc-authenticated existing) (not authenticate)))
        (values existing nil)
        (let ((conn (%dial resolver server authenticate timeout)))
          (concurrency-protocol:with-lock ((%lock resolver))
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

(defun %forget (conn sent)
  "Drop the ids of the SENT messages from CONN's pending and response tables."
  (concurrency-protocol:with-lock ((dc-lock conn))
    (dolist (m sent)
      (remhash (dns-message-id m) (dc-pending conn))
      (remhash (dns-message-id m) (dc-responses conn)))))

(defun %send (conn query)
  "Give QUERY a fresh id on CONN (dns-protocol's RANDOM-MESSAGE-ID, a CSPRNG),
write it → the sent message. A failed write takes the id back."
  (let ((q (copy-dns-message query))
        (written nil))
    (concurrency-protocol:with-lock ((dc-lock conn))
      (loop for id = (random-message-id)
            unless (gethash id (dc-pending conn))
              do (setf (dns-message-id q) id
                       (gethash id (dc-pending conn)) t)
                 (return)))
    (unwind-protect
         (let ((wire (encode-message q)))
           (concurrency-protocol:with-lock ((dc-write-lock conn))
             (write-sequence (%u16 (length wire)) (dc-tls conn))
             (write-sequence wire (dc-tls conn))
             (finish-output (dc-tls conn)))
           (setf written t))
      (unless written
        (%forget conn (list q))))
    q))

(defun %read-one (conn)
  "Read one framed message from CONN and file it under its id."
  (let* ((head (%read-exactly (dc-tls conn) 2))
         (body (%read-exactly (dc-tls conn) (logior (ash (aref head 0) 8) (aref head 1))))
         (message (decode-message body)))
    (concurrency-protocol:with-lock ((dc-lock conn))
      (when (gethash (dns-message-id message) (dc-pending conn))
        (setf (gethash (dns-message-id message) (dc-responses conn)) message)))))

(defun %await (conn sent deadline)
  "Wait for the answer to SENT on CONN; one waiter at a time reads frames for
everyone (RFC 7858 §3.3: answers may come in any order). Every hand-over wakes
all waiters, so the one whose answer was filed sees it at once."
  (let ((id (dns-message-id sent)))
    (loop
      (let ((reader nil))
        (concurrency-protocol:with-lock ((dc-lock conn))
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
                (concurrency-protocol:condition-wait (dc-cv conn) (dc-lock conn) :timeout left)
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
            (concurrency-protocol:with-lock ((dc-lock conn))
              (setf (dc-reading conn) nil)
              (concurrency-protocol:condition-broadcast (dc-cv conn)))))))))

(defun %notify-all (conn)
  "Wake every waiter on CONN."
  (concurrency-protocol:with-lock ((dc-lock conn))
    (concurrency-protocol:condition-broadcast (dc-cv conn))))

(defun %exchange-on (conn queries timeout)
  "Send every query on CONN, then collect the answers → responses, in order. On
a non-local exit (timeout, a reply that does not match, a dead connection) the
ids of every query sent here leave CONN's tables, and the waiters are woken."
  (let ((deadline (+ (get-internal-real-time) (round (* timeout internal-time-units-per-second))))
        (sent '())
        (done nil))
    (unwind-protect
         (progn
           (handler-case (dolist (q queries) (push (%send conn q) sent))
             (io-protocol:io-error (e)
               (%kill conn (make-condition 'dns-transport-error :cause e
                                                                :message "write failed"))
               (error (dc-dead conn)))
             (stream-error (e)
               (%kill conn (make-condition 'dns-transport-error :cause e
                                                                :message "write failed"))
               (error (dc-dead conn))))
           (setf sent (reverse sent))
           (prog1 (mapcar (lambda (query s)
                            (let ((response (%await conn s deadline)))
                              (unless (response-matches-query-p s response)
                                (error 'dns-format-error
                                       :message "response does not match the query"))
                              ;; the caller's id back
                              (setf (dns-message-id response) (dns-message-id query))
                              response))
                          queries sent)
             (setf done t)))
      (unless done
        (%forget conn sent))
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
