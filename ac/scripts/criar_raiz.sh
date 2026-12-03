#!/bin/sh
# Cria a AC raiz do zero (apaga qualquer AC anterior). Usada uma única vez.
set -e
d=/dados/raiz
rm -rf /dados/raiz /dados/inter /publico/* /proxy_pki/* /troca/*
mkdir -p $d/newcerts
: > $d/index.txt
echo 1000 > $d/serial
echo 1000 > $d/crlnumber
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -aes-256-cbc \
    -pass env:SENHA_RAIZ -out $d/key.pem
openssl req -new -x509 -config /ac/openssl/raiz.cnf -extensions v3_raiz \
    -key $d/key.pem -passin env:SENHA_RAIZ -sha384 -days 3650 \
    -subj "/CN=AC Raiz Mensageiro $MATRICULA" -out $d/cert.pem
# LCR da raiz (vazia): o nginx exige a LCR de toda a cadeia
openssl ca -config /ac/openssl/raiz.cnf -gencrl -passin env:SENHA_RAIZ -out $d/crl.pem
cp $d/cert.pem /publico/raiz.pem
echo "AC raiz criada."
