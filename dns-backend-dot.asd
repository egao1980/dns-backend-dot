(defsystem "dns-backend-dot"
  :version "0.4.1"
  :description "DNS over TLS (RFC 7858) for dns-protocol: port 853 over io-socket/tls, certificate and SPKI pin checks, mutual TLS, connection reuse and pipelining, EDNS padding"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ((:version "dns-protocol" "0.11.0")
               (:version "ip-protocol" "0.3.0")
               "io-protocol" (:version "io-socket" "0.15.0") "io-socket/tls"
               (:version "cl-stack-ssl" "3.5.9.19") (:version "concurrency-protocol" "0.1.1")
               (:version "crypto-protocol" "0.5.1") "crypto-backend-ironclad"
               "encoding-protocol")
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "pins")
               (:file "resolver"))
  :in-order-to ((test-op (test-op "dns-backend-dot/tests"))))

(defsystem "dns-backend-dot/tests"
  :depends-on ("dns-backend-dot" (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2") "bordeaux-threads")
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "server")
               (:static-file "../parity/dot_client.py")
               (:static-file "../parity/dot_server.py")
               (:file "dot-test")
               (:file "ddr-test")
               (:file "parity-test")
               (:file "live-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
