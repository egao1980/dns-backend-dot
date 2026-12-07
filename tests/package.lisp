(defpackage #:dns-backend-dot/tests
  (:use #:cl #:rove #:dns-protocol #:dns-backend-dot))

(in-package #:dns-backend-dot/tests)

(defun cert (name)
  (namestring (asdf:system-relative-pathname "dns-backend-dot" (format nil "tests/certs/~a" name))))
