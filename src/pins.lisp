(in-package #:dns-backend-dot)

;;;; SPKI pins (RFC 7469 form, RFC 7858 §4.2): base64 of the SHA-256 of a
;;;; certificate's SubjectPublicKeyInfo. crypto-protocol reads the certificate.

(defun %certificate-pin (cert)
  (let ((spki (stack-crypto:key-der (stack-crypto:certificate-public-key cert))))
    (stack-encoding:encode (stack-crypto:digest spki :algorithm :sha256) :encoding :base64)))

(defun certificate-der-spki-pin (der)
  "The SPKI pin of the certificate in DER octets."
  (%certificate-pin (stack-crypto:load-certificate der :format :der)))

(defun spki-pin (certificate)
  "The SPKI pin (base64 SHA-256 of the public key) of CERTIFICATE: a
pathname or PEM text of a certificate file, or DER octets. The same as
openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64."
  (%certificate-pin (stack-crypto:load-certificate certificate)))
