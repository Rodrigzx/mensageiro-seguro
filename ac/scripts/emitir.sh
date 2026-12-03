#!/bin/sh
# Uso: emitir.sh usuario <nome>   (lê /troca/<nome>.csr, grava /troca/<nome>.pem)
#      emitir.sh servidor         (gera chave e certificado do servidor, 90 dias)
set -e
CNF=/ac/openssl/intermediaria.cnf
recusar() { echo "EMISSÃO RECUSADA: $1" >&2; exit 1; }

verificar_csr() {
    saida=$(openssl req -in "$1" -verify -noout 2>&1) || recusar "assinatura do CSR não confere (sem prova de posse)"
    echo "$saida" | grep -q "verify OK" || recusar "assinatura do CSR não confere (sem prova de posse)"
    if openssl req -in "$1" -noout -text | grep -q "CA:TRUE"; then recusar "CSR pede CA:TRUE"; fi
}

case "$1" in
usuario)
    nome="$2"
    echo "$nome" | grep -Eq '^[a-z][a-z0-9]*$' || recusar "nome de usuário inválido"
    csr="/troca/$nome.csr"
    [ -f "$csr" ] || recusar "CSR não encontrado: $csr"
    verificar_csr "$csr"
    cn=$(openssl req -in "$csr" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= *//p')
    [ "$cn" = "$nome" ] || recusar "nome comum do CSR ($cn) difere do usuário ($nome)"
    cat > /tmp/usuario.ext <<EOT
[ v3_usuario ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = email:$nome@cerradosaude.lab
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOT
    openssl ca -config $CNF -extfile /tmp/usuario.ext -extensions v3_usuario -days 365 -notext -batch \
        -in "$csr" -out "/troca/$nome.pem" -passin env:SENHA_INTER
    echo "Certificado de $nome emitido: $(openssl x509 -in /troca/$nome.pem -noout -serial)"
    ;;
servidor)
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes-256-cbc \
        -pass env:SENHA_SERVIDOR -out /proxy_pki/servidor.key
    printf '%s' "$SENHA_SERVIDOR" > /proxy_pki/servidor.pass
    openssl req -new -key /proxy_pki/servidor.key -passin env:SENHA_SERVIDOR \
        -config $CNF -subj "/CN=mensageiro.lab" -out /tmp/servidor.csr
    verificar_csr /tmp/servidor.csr
    openssl ca -config $CNF -extensions v3_servidor -days 90 -notext -batch \
        -in /tmp/servidor.csr -out /tmp/servidor.crt -passin env:SENHA_INTER
    cat /tmp/servidor.crt /publico/intermediaria.pem /publico/raiz.pem > /proxy_pki/servidor.pem
    echo "Certificado do servidor emitido."
    ;;
*)
    recusar "uso: emitir.sh usuario <nome> | emitir.sh servidor"
    ;;
esac
