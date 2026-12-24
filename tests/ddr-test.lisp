(in-package #:dns-backend-dot/tests)

;;; MAKE-DESIGNATED-RESOLVER on DOT-DESIGNATION (#11, RFC 9462). Designations
;;; come from DISCOVER-DESIGNATED-RESOLVERS over a stub plain resolver whose
;;; _dns.resolver.arpa SVCB answer points at the loopback DoT server.

(defvar *svcb-answer* '() "SVCB answer records for _dns.resolver.arpa.")

(defclass ddr-plain-resolver (dns-resolver) ()
  (:documentation "Answers _dns.resolver.arpa SVCB from *SVCB-ANSWER*."))

(defmethod resolver-query ((r ddr-plain-resolver) message)
  (make-dns-message :id (dns-message-id message) :qr t :rd t :ra t
                    :questions (dns-message-questions message)
                    :answers *svcb-answer*))

(defun dot-designation-for (address port &key (privacy :strict) hints)
  "The DoT designation the plain resolver at ADDRESS gives for dns.test:PORT."
  (let ((*svcb-answer*
          (list (make-record :svcb "_dns.resolver.arpa" :ttl 300 :priority 1
                                                       :target "dns.test"
                                                       :params (append (list '(:alpn "dot") (cons :port port))
                                                                       (and hints (list (cons :ipv4hint hints))))))))
    (first (discover-designated-resolvers (make-instance 'ddr-plain-resolver) address
                                          :privacy privacy))))

(defclass loopback-dot-designation (dot-designation) ()
  (:documentation "An opportunistic designation dialled on 127.0.0.1: the test
server cannot listen on the private plain-resolver IP."))

(defmethod designation-addresses ((d loopback-dot-designation))
  (list (ip-protocol:parse-ip "127.0.0.1")))

(defmacro with-designated ((var designation &rest keys) &body body)
  `(let ((,var (make-designated-resolver ,designation :ca-file (cert "ca.crt") :timeout 2 ,@keys)))
     (unwind-protect (progn ,@body)
       (close-dot-resolver ,var))))

(deftest designated-dot-resolver
  (testing "verified: the certificate lists the plain resolver's IP"
    (with-dot-server (srv)
      (let ((d (dot-designation-for "127.0.0.1" (ts-port srv) :hints '("127.0.0.1"))))
        (ok (eq :verified (designation-mode d)))
        (with-designated (r d :privacy :opportunistic)
          (ok (typep r 'dot-resolver))
          (ok (eq :strict (resolver-privacy r)) "verified is strict whatever the caller asked")
          (let ((s (first (resolver-servers r))))
            (ok (equal "dns.test" (dot-server-name s)))
            (ok (= (ts-port srv) (dot-server-port s)))
            (ok (equal '("127.0.0.1") (dot-server-addresses s)))
            (ok (equal "127.0.0.1" (dot-server-certificate-address s))))
          (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r))))))))
  (testing "verified: an IP the certificate does not list is refused, nothing sent"
    (with-dot-server (srv)
      (let ((d (dot-designation-for "192.0.2.1" (ts-port srv) :hints '("127.0.0.1"))))
        (ok (eq :verified (designation-mode d)))
        (with-designated (r d)
          (let ((e (first (failure-errors (lambda () (resolve "a.test" :a :resolver r))))))
            (ok (typep e 'dns-tls-authentication-error) (format nil "~a" e))
            (ok (search "192.0.2.1" (princ-to-string e)) "names the IP")))
        (ok (null (ts-queries srv))))))
  (testing "opportunistic: same IP only, goes on unauthenticated with a warning"
    (with-dot-server (srv)
      (let ((d (dot-designation-for "10.0.0.53" (ts-port srv) :privacy :opportunistic)))
        (ok (eq :opportunistic (designation-mode d)))
        (with-designated (r d)
          (ok (eq :opportunistic (resolver-privacy r)))
          (ok (equal '("10.0.0.53") (dot-server-addresses (first (resolver-servers r))))))
        (change-class d 'loopback-dot-designation)
        (with-designated (r d)
          (let ((kinds '()))
            (handler-bind ((dns-privacy-downgrade
                             (lambda (w) (push (dns-privacy-downgrade-kind w) kinds)
                               (muffle-warning w))))
              (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
            (ok (equal '(:unauthenticated) kinds)))
          (ok (= 1 (length (ts-queries srv))))))))
  (testing "other keys reach make-dot-resolver"
    (with-dot-server (srv)
      (let ((d (dot-designation-for "127.0.0.1" (ts-port srv) :hints '("127.0.0.1"))))
        (with-designated (r d :padding nil :attempts 1)
          (ok (= 1 (resolver-attempts r))))))))

(deftest ddr-resolver-over-dot
  (with-dot-server (srv)
    (let* ((*svcb-answer*
             (list (make-record :svcb "_dns.resolver.arpa" :ttl 300 :priority 1
                                :target "dns.test"
                                :params (list '(:alpn "dot")
                                              (cons :port (ts-port srv))
                                              '(:ipv4hint "127.0.0.1")))))
           (r (make-ddr-resolver (make-instance 'ddr-plain-resolver) "127.0.0.1"
                                 :initargs (list :ca-file (cert "ca.crt") :timeout 2))))
      (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r))))
      (ok (typep (ddr-resolver-current r) 'dot-resolver))
      (ok (eq :verified (designation-mode (ddr-resolver-designation r))))
      (close-dot-resolver (ddr-resolver-current r)))))
