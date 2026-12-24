(in-package #:dns-backend-dot/tests)

(defparameter +server-pin+ "8+K/rm50l22vlC0uui46wR47+zPvK9pKcrbTB/akhdU="
  "SPKI pin of tests/certs/server.crt, from the openssl CLI (tests/certs/README.md).")

(defmacro with-resolver ((var servers &rest keys) &body body)
  `(let ((,var (make-dot-resolver ,servers :ca-file (cert "ca.crt") :timeout 2 ,@keys)))
     (unwind-protect (progn ,@body)
       (close-dot-resolver ,var))))

(defun addresses (records)
  (mapcar (lambda (r) (ip-protocol:ip-string (record-address r))) records))

(defun failure-errors (thunk)
  "The DNS-NO-NAMESERVERS errors THUNK ends with, or its other condition."
  (handler-case (progn (funcall thunk) nil)
    (dns-no-nameservers (c) (mapcar #'cdr (dns-no-nameservers-errors c)))
    (dns-error (c) (list c))))

(deftest spki-pin-matches-openssl
  (ok (string= +server-pin+ (spki-pin (pathname (cert "server.crt")))))
  (ok (string/= +server-pin+ (spki-pin (pathname (cert "rogue.crt"))))))

(deftest resolve-over-tls
  (with-dot-server (srv)
    (with-resolver (r (list (local-server srv)))
      (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r))))
      (ok (equal '("2001:db8::1") (addresses (resolve "a.test" :aaaa :resolver r))))
      (ok (signals (resolve "missing.test" :a :resolver r) 'dns-name-error))
      (testing "one connection for every query (reuse)"
        (ok (= 1 (ts-connections srv))))
      (testing "queries padded to 128-octet blocks (RFC 8467)"
        (ok (= 3 (length (ts-queries srv))))
        (ok (every (lambda (q) (zerop (mod (first q) 128))) (ts-queries srv)))
        (ok (every #'second (ts-queries srv))))))
  (testing "no padding when asked"
    (with-dot-server (srv)
      (with-resolver (r (list (local-server srv)) :padding nil)
        (resolve "a.test" :a :resolver r)
        (ok (null (second (first (ts-queries srv)))))))))

(deftest answer-cache
  (testing "#8: two resolves, one exchange"
    (with-dot-server (srv)
      (with-resolver (r (list (local-server srv)) :cache t)
        (ok (typep (resolver-cache r) 'dns-cache))
        (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r))))
        (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r))))
        (ok (= 1 (length (ts-queries srv))))
        (ok (= 1 (dns-cache-hits (resolver-cache r)))))))
  (testing "no cache by default"
    (with-dot-server (srv)
      (with-resolver (r (list (local-server srv)))
        (ok (null (resolver-cache r)))))))

(deftest pipelined-queries
  (with-dot-server (srv :batch 3)
    (with-resolver (r (list (local-server srv)))
      (let ((responses (query-pipelined r (list (make-query "a.test" :a :id 1)
                                                 (make-query "b.test" :a :id 2)
                                                 (make-query "c.test" :a :id 3)))))
        (ok (equal '(1 2 3) (mapcar #'dns-message-id responses)))
        (ok (equal '(("192.0.2.1") ("192.0.2.2") ("192.0.2.3"))
                   (mapcar (lambda (m) (addresses (dns-message-answers m))) responses))
            "answered in reverse order, matched by id")
        (ok (= 1 (ts-connections srv))))))
  (testing "threads share the connection"
    (with-dot-server (srv)
      (with-resolver (r (list (local-server srv)))
        (resolve "a.test" :a :resolver r)
        (let* ((results (make-array 8 :initial-element nil))
               (threads (loop for i below 8
                              collect (let ((i i))
                                        (bt:make-thread
                                         (lambda ()
                                           (setf (aref results i)
                                                 (addresses (resolve (if (evenp i) "a.test" "b.test")
                                                                     :a :resolver r)))))))))
          (mapc #'bt:join-thread threads)
          (ok (loop for i below 8
                    always (equal (aref results i) (if (evenp i) '("192.0.2.1") '("192.0.2.2")))))
          (ok (= 1 (ts-connections srv))))))))

(defun %seconds-since (start)
  (/ (- (get-internal-real-time) start) internal-time-units-per-second))

(deftest waiters-all-woken
  ;; #3 (a): four threads on one connection, answered newest first. Each call
  ;; returns when its answer is read, well before the 2 s timeout.
  (with-dot-server (srv :batch 4)
    (with-resolver (r (list (local-server srv)) :attempts 1)
      (query-pipelined r (list (make-query "a.test" :a) (make-query "b.test" :a)
                               (make-query "c.test" :a) (make-query "a.test" :aaaa)))
      (dotimes (round 3)
        (let* ((names '(("a.test" :a "192.0.2.1") ("b.test" :a "192.0.2.2")
                        ("c.test" :a "192.0.2.3") ("a.test" :aaaa "2001:db8::1")))
               (results (make-array 4 :initial-element nil))
               (threads (loop for i below 4
                              collect (let ((i i))
                                        (bt:make-thread
                                         (lambda ()
                                           (let ((start (get-internal-real-time))
                                                 (spec (nth i names)))
                                             (setf (aref results i)
                                                   (list (handler-case
                                                             (addresses (resolve (first spec) (second spec)
                                                                                 :resolver r))
                                                           (dns-error (e) e))
                                                         (%seconds-since start))))))))))
          (mapc #'bt:join-thread threads)
          (ok (loop for i below 4
                    always (equal (first (aref results i)) (list (third (nth i names)))))
              (format nil "round ~d: every thread got its own answer" round))
          (ok (loop for i below 4 always (< (second (aref results i)) 1.0))
              (format nil "round ~d: no call waited for the timeout ~s" round
                      (map 'list #'second results)))))
      (ok (= 1 (ts-connections srv))))))

(deftest dead-connection-wakes-every-waiter
  ;; #3 (a): the shared connection closes with four queries in flight. Every
  ;; waiter learns at once and redials; none sleeps to its 2 s timeout.
  (with-dot-server (srv :break-first 4)
    (with-resolver (r (list (local-server srv)) :attempts 1)
      (resolve "a.test" :a :resolver r)
      (let* ((specs '(("a.test" :a "192.0.2.1") ("b.test" :a "192.0.2.2")
                      ("c.test" :a "192.0.2.3") ("a.test" :aaaa "2001:db8::1")))
             (results (make-array 4 :initial-element nil))
             (threads (loop for i below 4
                            collect (let ((i i))
                                      (bt:make-thread
                                       (lambda ()
                                         (let ((start (get-internal-real-time))
                                               (spec (nth i specs)))
                                           (setf (aref results i)
                                                 (list (handler-case
                                                           (addresses (resolve (first spec) (second spec)
                                                                               :resolver r))
                                                         (dns-error (e) e))
                                                       (%seconds-since start))))))))))
        (mapc #'bt:join-thread threads)
        (ok (loop for i below 4
                  always (equal (first (aref results i)) (list (third (nth i specs)))))
            "every thread got its answer over a new connection")
        (ok (loop for i below 4 always (< (second (aref results i)) 1.0))
            (format nil "no call waited for the timeout ~s" (map 'list #'second results)))))))

(deftest failed-pipeline-leaves-nothing-in-flight
  ;; #3 (b): the first query times out; the ids of the other two are dropped.
  (with-dot-server (srv :drop '("slow.test"))
    (with-resolver (r (list (local-server srv)))
      (ok (signals (query-pipelined r (list (make-query "slow.test" :a)
                                            (make-query "a.test" :a)
                                            (make-query "b.test" :a))
                                    :timeout 0.5)
                   'dns-timeout))
      (ok (= 0 (dot-resolver-in-flight r)))))
  (with-dot-server (srv)
    (with-resolver (r (list (local-server srv)))
      (ok (= 3 (length (query-pipelined r (list (make-query "a.test" :a)
                                                (make-query "b.test" :a)
                                                (make-query "c.test" :a))))))
      (ok (= 0 (dot-resolver-in-flight r)) "after success too"))))

(deftest reply-without-question-refused
  ;; A NOERROR reply with records but no question is not the answer
  ;; (dns-backend-stub#8, the same rule here).
  (with-dot-server (srv)
    (with-resolver (r (list (local-server srv)) :attempts 1)
      (ok (signals (resolve "noquestion.test" :a :resolver r) 'dns-error))
      (ok (= 0 (dot-resolver-in-flight r))))))

(deftest certificate-checks
  (testing "wrong name refused, nothing sent"
    (with-dot-server (srv)
      (with-resolver (r (list (local-server srv :name "wrong.test")))
        (let ((errors (failure-errors (lambda () (resolve "a.test" :a :resolver r)))))
          (ok (typep (first errors) 'dns-tls-authentication-error) (format nil "~a" errors))
          (ok (search "not for this name" (princ-to-string (first errors))) "says why"))
        (ok (null (ts-queries srv))))))
  (testing "untrusted CA refused"
    (with-dot-server (srv :cert "rogue.crt" :key "rogue.key")
      (with-resolver (r (list (local-server srv)))
        (let ((e (first (failure-errors (lambda () (resolve "a.test" :a :resolver r))))))
          (ok (typep e 'dns-tls-authentication-error) (format nil "~a" e))
          (ok (search "not trusted" (princ-to-string e)) "says why"))
        (ok (null (ts-queries srv))))))
  (testing "pins"
    (with-dot-server (srv)
      (with-resolver (r (list (local-server srv :pins (list +server-pin+))))
        (ok (resolve "a.test" :a :resolver r)))
      (with-resolver (r (list (local-server srv :pins '("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="))))
        (let ((e (first (failure-errors (lambda () (resolve "a.test" :a :resolver r))))))
          (ok (typep e 'dns-tls-pin-error) (format nil "~a" e))
          (ok (and (typep e 'dns-tls-pin-error)
                   (string= +server-pin+ (dns-tls-pin-error-actual e))))))
      (testing "resolver-wide pins"
        (with-resolver (r (list (local-server srv)) :pins (list "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="))
          (ok (typep (first (failure-errors (lambda () (resolve "a.test" :a :resolver r))))
                     'dns-tls-pin-error))))
      (ok (= 1 (length (ts-queries srv))) "only the pinned-right resolver sent a query"))))

(deftest mutual-tls
  (with-dot-server (srv :client-ca "ca.crt")
    (with-resolver (r (list (local-server srv))
                    :certificate (cert "client.crt") :key (cert "client.key"))
      (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
    (with-resolver (r (list (local-server srv)) :attempts 1)
      (ok (typep (first (failure-errors (lambda () (resolve "a.test" :a :resolver r))))
                 'dns-transport-error)
          "no client certificate: refused"))
    (ok (= 1 (length (ts-queries srv))))))

(deftest failover-and-timeouts
  (let ((dead-port (let ((l (io-socket:socket-listen "127.0.0.1" 0)))
                     (prog1 (io-socket:socket-listener-port l) (io-socket:close-listener l)))))
    (with-dot-server (srv)
      (with-resolver (r (list (list "dns.test" :addresses '("127.0.0.1") :port dead-port)
                              (local-server srv)))
        (let ((seen '()))
          (handler-bind ((dns-exchange-failed
                           (lambda (c) (push (dns-exchange-failed-error c) seen))))
            (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
          ;; refused at once on Unix; Windows retries a closed port until the timeout
          (ok (typep (first seen) '(or dns-transport-error dns-timeout))
              (format nil "the dead server's error was announced: ~a" seen))))))
  (testing "a server that never answers times out"
    (with-dot-server (srv :silent t)
      (with-resolver (r (list (local-server srv)) :timeout 0.5 :attempts 1)
        (let ((start (get-internal-real-time)))
          (ok (signals (resolve "a.test" :a :resolver r) 'dns-timeout))
          (ok (< (/ (- (get-internal-real-time) start) internal-time-units-per-second) 3)))))))

(defclass plain-resolver (dns-resolver)
  ((asked :initform 0 :accessor plain-asked)))

(defmethod resolver-query ((r plain-resolver) message)
  (incf (plain-asked r))
  (zone-answer message))

(deftest privacy-modes
  (testing "strict: a bad certificate is an error, never a downgrade"
    (with-dot-server (srv :cert "rogue.crt" :key "rogue.key")
      (with-resolver (r (list (local-server srv)))
        (ok (signals (resolve "a.test" :a :resolver r) 'dns-no-nameservers))
        (ok (null (ts-queries srv))))
      (ok (signals (make-dot-resolver "dns.test" :fallback (make-instance 'plain-resolver))
                   'dns-error)
          "strict mode takes no plain fallback")))
  (testing "opportunistic: encrypted without authentication, with a warning"
    (with-dot-server (srv :cert "rogue.crt" :key "rogue.key")
      (with-resolver (r (list (local-server srv)) :privacy :opportunistic)
        (let ((kinds '()))
          (handler-bind ((dns-privacy-downgrade
                           (lambda (w) (push (dns-privacy-downgrade-kind w) kinds) (muffle-warning w))))
            (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
          (ok (equal '(:unauthenticated) kinds))
          (ok (= 1 (length (ts-queries srv))))))))
  (testing "opportunistic: plain fallback once every TLS server failed"
    (let ((plain (make-instance 'plain-resolver)))
      (with-resolver (r (list (list "dns.test" :addresses '("127.0.0.1") :port 1))
                      :privacy :opportunistic :fallback plain :attempts 1)
        (let ((kinds '()))
          (handler-bind ((dns-privacy-downgrade
                           (lambda (w) (push (dns-privacy-downgrade-kind w) kinds) (muffle-warning w))))
            (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
          (ok (equal '(:cleartext) kinds))
          (ok (= 1 (plain-asked plain))))))))

(deftest search-list
  (with-dot-server (srv)
    (with-resolver (r (list (local-server srv)) :search '("corp.test"))
      (ok (equal '("10.0.0.7") (addresses (resolve "host" :a :resolver r)))))))
