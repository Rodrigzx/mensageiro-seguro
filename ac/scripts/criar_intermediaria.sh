#!/bin/sh
# Cria a AC intermediária, assinada pela raiz. Último uso da chave da raiz.
set -e
d=/dados/inter
rm -rf $d
mkdir -p $d/newcerts
: > $d/index.txt
echo 1000 > $d/serial
echo 1000 > $d/crlnumber
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes-256-cbc \
    -pass env:SENHA_INTER -out $d/key.pem
openssl req -new -config /ac/openssl/intermediaria.cnf -key $d/key.pem -passin env:SENHA_INTER \
    -subj "/CN=AC Intermediaria Mensageiro $MATRICULA" -out $d/csr.pem
openssl ca -config /ac/openssl/raiz.cnf -extensions v3_inter -days 1825 -notext -batch \
    -in $d/csr.pem -out $d/cert.pem -passin env:SENHA_RAIZ
cp $d/cert.pem /publico/intermediaria.pem
cat $d/cert.pem /dados/raiz/cert.pem > /publico/cadeia.pem
/ac/scripts/gerar_lcr.sh
echo "AC intermediária criada."
