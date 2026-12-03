#!/bin/sh
# Uso: revogar.sh <numero-de-serie-em-hex>   (depois: nginx -s reload no proxy)
set -e
serial=$(echo "$1" | tr 'a-f' 'A-F')
f="/dados/inter/newcerts/$serial.pem"
[ -f "$f" ] || { echo "número de série não encontrado: $1" >&2; exit 1; }
openssl ca -config /ac/openssl/intermediaria.cnf -revoke "$f" -passin env:SENHA_INTER
/ac/scripts/gerar_lcr.sh
echo "Certificado $serial revogado e LCR atualizada."
