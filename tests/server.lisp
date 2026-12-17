(in-package #:dns-backend-dot/tests)

;;; A loopback DNS over TLS server on io-socket's tls-accept, answering from a
;;; small zone. Options: a client CA (mutual TLS), another certificate, a
;;; batch size (collect that many queries on a connection, answer them in
;;; reverse order: pipelining), silence (never answer).

(defparameter *zone*
  (list (list "a.test" :a (list (make-record :a "a.test" :ttl 60 :address "192.0.2.1")))
        (list "a.test" :aaaa (list (make-record :aaaa "a.test" :ttl 60 :address "2001:db8::1")))
        (list "b.test" :a (list (make-record :a "b.test" :ttl 60 :address "192.0.2.2")))
        (list "c.test" :a (list (make-record :a "c.test" :ttl 60 :address "192.0.2.3")))
        (list "mx.test" :mx (list (make-record :mx "mx.test" :ttl 300 :preference 10
                                                             :exchange "mail.test")))
        (list "host.corp.test" :a (list (make-record :a "host.corp.test" :address "10.0.0.7")))
        (list "noquestion.test" :a (list (make-record :a "noquestion.test" :ttl 60 :address "6.6.6.6")))))

(defun zone-answer (query)
  (let* ((q (first (dns-message-questions query)))
         (entry (find-if (lambda (e) (and (name-equal (first e) (dns-question-name q))
                                          (eq (second e) (dns-question-type q))))
                         *zone*))
         (known (find (dns-question-name q) *zone* :key #'first :test #'name-equal)))
    (pad-message
     (make-dns-message :id (dns-message-id query) :qr t :aa t :rd t :ra t
                       :rcode (if known :noerror :nxdomain)
                       :questions (if (name-equal "noquestion.test" (dns-question-name q))
                                      '()  ; dns-backend-stub#8: right id, no question
                                      (dns-message-questions query))
                       :answers (third entry)
                       :edns (make-dns-edns))
     :block 468)))

(defstruct (dot-test-server (:conc-name ts-))
  listener port (threads '()) (lock (bt:make-lock "dot test server"))
  (connections 0) (queries '()) (handshake-failures 0)
  batch silent
  (drop '())                            ; names never answered
  break-first)                          ; see %SERVE-CONNECTION                           ; names never answered

(defun ts-note (server key &optional value)
  (bt:with-lock-held ((ts-lock server))
    (ecase key
      (:connection (incf (ts-connections server)))
      (:failure (incf (ts-handshake-failures server)))
      (:query (push value (ts-queries server))))))

(defun %frame (stream)
  (let ((head (make-array 2 :element-type '(unsigned-byte 8))))
    (when (= 2 (read-sequence head stream))
      (let* ((n (logior (ash (aref head 0) 8) (aref head 1)))
             (body (make-array n :element-type '(unsigned-byte 8))))
        (when (= n (read-sequence body stream))
          body)))))

(defun %write-frame (stream octets)
  (write-sequence (make-array 2 :element-type '(unsigned-byte 8)
                                :initial-contents (list (ldb (byte 8 8) (length octets))
                                                        (ldb (byte 8 0) (length octets))))
                  stream)
  (write-sequence octets stream)
  (finish-output stream))

(defun %serve-connection (server tls)
  ;; BREAK-FIRST N: the first connection answers its first query, then answers
  ;; nothing and closes once N more queries came; later ones answer as usual.
  (let ((break-after (and (ts-break-first server)
                          (= 1 (ts-connections server))
                          (1+ (ts-break-first server))))
        (seen 0))
    (unwind-protect
         (handler-case
             (let ((held '()))
               (loop for wire = (%frame tls)
                     while wire
                     do (let ((query (decode-message wire)))
                          (incf seen)
                          (ts-note server :query (list (length wire) (message-padding query)
                                                       (dns-question-name
                                                        (first (dns-message-questions query)))))
                          (when (and break-after (>= seen break-after))
                            (return))
                          (unless (or (ts-silent server)
                                      (and break-after (> seen 1))
                                      (member (dns-question-name (first (dns-message-questions query)))
                                              (ts-drop server) :test #'name-equal))
                            (push (zone-answer query) held)
                            (when (>= (length held) (or (ts-batch server) 1))
                              ;; newest first: out of order for a batch
                              (dolist (r held) (%write-frame tls (encode-message r)))
                              (setf held '()))))))
           (error () nil))
      (ignore-errors (close tls)))))

(defun %accept-loop (server context)
  (flet ((run ()
           (loop
             (let ((tls (handler-case
                            (io-socket:tls-accept (ts-listener server)
                                                  :certificate (cert (or (getf context :cert) "server.crt"))
                                                  :key (cert (or (getf context :key) "server.key"))
                                                  :handshake-timeout 5)
                          (io-protocol:io-error () (ts-note server :failure) :again))))
               (cond ((null tls) (return))
                     ((eq tls :again))
                     (t (ts-note server :connection)
                        (let ((thread (bt:make-thread (lambda () (%serve-connection server tls))
                                                      :name "dot test connection")))
                          (bt:with-lock-held ((ts-lock server))
                            (push thread (ts-threads server))))))))))
    (let ((ctx (getf context :ssl-context)))
      (if ctx
          (cl+ssl:with-global-context (ctx) (run))
          (run)))))

(defun start-dot-server (&key client-ca (cert "server.crt") (key "server.key") batch silent drop break-first)
  (let* ((listener (io-socket:socket-listen "127.0.0.1" 0))
         (server (make-dot-test-server :listener listener
                                       :port (io-socket:socket-listener-port listener)
                                       :batch batch :silent silent :drop drop
                                       :break-first break-first))
         (ctx (and client-ca
                   (let ((c (cl+ssl:make-context
                             :verify-mode (logior cl+ssl:+ssl-verify-peer+
                                                  cl+ssl:+ssl-verify-fail-if-no-peer-cert+)
                             :verify-location (cert client-ca))))
                     (cl-stack-ssl:apply-tls-defaults :context c)
                     c))))
    (push (bt:make-thread (lambda () (%accept-loop server (list :cert cert :key key
                                                                :ssl-context ctx)))
                          :name "dot test accept")
          (ts-threads server))
    server))

(defun stop-dot-server (server)
  (io-socket:close-listener (ts-listener server))
  (bt:join-thread (car (last (ts-threads server)))))

(defmacro with-dot-server ((var &rest options) &body body)
  `(let ((,var (start-dot-server ,@options)))
     (unwind-protect (progn ,@body)
       (stop-dot-server ,var))))

(defun local-server (server &rest keys &key (name "dns.test") &allow-other-keys)
  "A server spec dialling SERVER on 127.0.0.1 under authentication NAME."
  (list* name :addresses '("127.0.0.1") :port (ts-port server)
              (loop for (k v) on keys by #'cddr unless (eq k :name) append (list k v))))
