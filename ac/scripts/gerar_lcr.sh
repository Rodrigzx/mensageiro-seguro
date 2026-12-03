#!/bin/sh
# Gera a LCR da intermediária e publica junto com a da raiz.
set -e
openssl ca -config /ac/openssl/intermediaria.cnf -gencrl -passin env:SENHA_INTER -out /dados/inter/crl.pem
cat /dados/inter/crl.pem /dados/raiz/crl.pem > /publico/lcr.pem
