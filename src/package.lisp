(defpackage #:dns-backend-dot
  (:use #:cl #:dns-protocol)
  (:export
   ;; servers
   #:dot-server #:make-dot-server #:dot-server-name #:dot-server-port
   #:dot-server-addresses #:dot-server-pins
   ;; resolver
   #:dot-resolver #:make-dot-resolver #:close-dot-resolver
   #:query-pipelined
   ;; pins
   #:spki-pin #:certificate-der-spki-pin #:dot-resolver-in-flight #:dot-server-certificate-address))

(in-package #:dns-backend-dot)
