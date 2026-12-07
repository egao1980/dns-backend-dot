(in-package #:dns-backend-dot/tests)

;;; Public DNS over TLS servers. Opt in with DNS_LIVE_TESTS=1; CI skips them.

(defun live-p () (equal (uiop:getenv "DNS_LIVE_TESTS") "1"))

(deftest live-dot
  (if (not (live-p))
      (skip "set DNS_LIVE_TESTS=1 for live DNS over TLS queries")
      (dolist (server '(("one.one.one.one" :addresses ("1.1.1.1" "1.0.0.1"))
                        ("dns.quad9.net" :addresses ("9.9.9.9" "149.112.112.112"))))
        (testing (first server)
          (let ((r (make-dot-resolver (list server))))
            (unwind-protect
                 (progn
                   (ok (plusp (length (resolve "example.com" :a :resolver r))))
                   (ok (plusp (length (resolve "gmail.com" :mx :resolver r))))
                   (ok (signals (resolve "nonexistent.invalid" :a :resolver r) 'dns-name-error)))
              (close-dot-resolver r)))))))
