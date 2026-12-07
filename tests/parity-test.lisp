(in-package #:dns-backend-dot/tests)

;;; Cross-check with dnspython (uv run --with dnspython): its DoT client
;;; against our test server, our client against a dnspython DoT server.
;;; Skipped without uv; fails in CI without it.

(defun uv-p ()
  (ignore-errors
   (zerop (nth-value 2 (uiop:run-program '("uv" "--version") :ignore-error-status t)))))

(defun parity-script (name)
  (namestring (asdf:system-relative-pathname "dns-backend-dot" (format nil "parity/~a" name))))

(defun uv-python (script &rest args)
  (list* "uv" "run" "-q" "--no-project" "--with" "dnspython" "python" "-I"
         (parity-script script) args))

(defmacro with-uv (&body body)
  `(cond ((uv-p) ,@body)
         ((equal (uiop:getenv "CI") "true") (fail "uv is missing in CI"))
         (t (skip "uv not on PATH"))))

(deftest dnspython-client-against-our-server
  (with-uv
    (with-dot-server (srv)
      (let* ((out (uiop:run-program (uv-python "dot_client.py" (princ-to-string (ts-port srv))
                                               (cert "ca.crt") "a.test" "A")
                                    :output :lines :error-output :output))
             (answer (first out)))
        (ok (equal "NOERROR 192.0.2.1" answer) (format nil "dnspython got ~s" out))
        (testing "dnspython pads as we do"
          (ok (zerop (mod (parse-integer (second out)) 128)))
          (ok (= (parse-integer (second out))
                 (length (encode-message (pad-message (make-query "a.test" :a)))))))))))

(deftest our-client-against-dnspython-server
  (with-uv
    (let* ((process (uiop:launch-program (uv-python "dot_server.py" (cert "server.crt")
                                                    (cert "server.key") "1")
                                         :output :stream :error-output nil))
           (port (parse-integer (read-line (uiop:process-info-output process)))))
      (unwind-protect
           (let ((r (make-dot-resolver (list (list "dns.test" :addresses '("127.0.0.1")
                                                               :port port))
                                       :ca-file (cert "ca.crt"))))
             (unwind-protect
                  (progn
                    (ok (equal '("192.0.2.53") (addresses (resolve "x.test" :a :resolver r))))
                    (ok (equal '("192.0.2.53") (addresses (resolve "y.test" :a :resolver r)))
                        "second query on the same connection"))
               (close-dot-resolver r)))
        (uiop:wait-process process)))))
