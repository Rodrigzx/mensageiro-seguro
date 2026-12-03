#!/usr/bin/env bash
export MSYS_NO_PATHCONV=1
# Recria a AC do zero, registra Alice, Bruno e Eva, troca mensagens e executa os ataques.
# Pré-requisito: docker compose up -d --build  (e arquivo .env criado a partir do .env.example)
cd "$(dirname "$0")"
[ -f .env ] || { echo "Crie o .env primeiro: cp .env.example .env"; exit 1; }

ac()  { docker compose exec -T ac "$@"; }
cli() { docker compose exec -T cliente "$@"; }
m()   { cli python /app/mensageiro.py "$@"; }

total=0; ok=0
teste() {
    local desc="$1"; shift
    total=$((total + 1))
    if "$@" > /tmp/testar_saida.txt 2>&1; then
        echo "OK      $desc"; ok=$((ok + 1))
    else
        echo "FALHOU  $desc"; sed 's/^/        /' /tmp/testar_saida.txt | tail -8
    fi
}

# ---- preparação (recria tudo do zero) ----
echo "== Preparando: AC do zero, usuários e servidor limpos =="
ac /ac/scripts/criar_raiz.sh > /dev/null && ac /ac/scripts/criar_intermediaria.sh > /dev/null \
    && ac /ac/scripts/emitir.sh servidor > /dev/null || { echo "falha ao criar a AC"; exit 1; }
docker compose exec -T servidor sh -c 'rm -f /dados/servidor.db'
cli sh -c 'rm -rf /dados/alice/* /dados/bruno/* /dados/eva/* /dados/cliente.log'
docker compose restart proxy > /dev/null
sleep 3

# ---- ambiente e isolamento ----
echo "== Ambiente =="
t_quatro()  { [ "$(docker compose ps --status running --services | wc -l)" -eq 4 ]; }
t_interno() { [ "$(cli curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://servidor:8000/)" = 403 ]; }
t_host()    { ! curl -s --max-time 3 -o /dev/null http://localhost:8000/; }
teste "quatro serviços em execução" t_quatro
teste "servidor responde pelo nome na rede interna (e recusa sem proxy)" t_interno
teste "servidor inacessível a partir do hospedeiro" t_host

# ---- AC ----
echo "== AC =="
t_verify() {
    ac sh -c 'openssl verify -CAfile /publico/raiz.pem -untrusted /publico/intermediaria.pem /proxy_pki/servidor.pem' | grep -q ': OK'
}
teste "certificado do servidor verificado pela cadeia" t_verify
t_csr_ruim() {
    ac sh -c 'openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /tmp/k.pem
        openssl req -new -key /tmp/k.pem -subj /CN=mallory -out /tmp/ok.csr
        sed "2s/./A/" /tmp/ok.csr > /tmp/ruim.csr; cp /tmp/ruim.csr /troca/mallory.csr
        ! /ac/scripts/emitir.sh usuario mallory'
}
teste "CSR adulterado é recusado pela AC" t_csr_ruim
t_csr_ca() {
    ac sh -c 'printf "[req]\ndistinguished_name=d\nreq_extensions=x\nprompt=no\n[d]\nCN=mallory\n[x]\nbasicConstraints=CA:TRUE\n" > /tmp/ca.cnf
        openssl req -new -key /tmp/k.pem -config /tmp/ca.cnf -out /troca/mallory.csr
        ! /ac/scripts/emitir.sh usuario mallory; rm -f /troca/mallory.csr'
}
teste "CSR com CA:TRUE é recusado pela AC" t_csr_ca

# ---- registro dos usuários ----
echo "== Registro =="
for u in alice bruno eva; do
    teste "registrar $u (chaves cifradas + CSR)" m registrar $u
    teste "AC emite certificado de $u" ac /ac/scripts/emitir.sh usuario $u
    teste "registrar $u (publica pacote de chaves)" m registrar $u
done
t_ext() {
    cli openssl x509 -in /dados/alice/cert.pem -noout -text | grep -q 'TLS Web Client Authentication' &&
    cli openssl x509 -in /dados/alice/cert.pem -noout -text | grep -q 'email:alice@'
}
teste "certificado de usuário tem clientAuth e e-mail no SAN" t_ext
t_enc() { ! cli grep -aqE 'PRIVATE KEY|alice' /dados/alice/chaves.enc; }
teste "arquivo de chaves não contém trecho legível" t_enc
t_senha() { ! cli env SENHA_ALICE=errada python /app/mensageiro.py -u alice receber; }
teste "senha incorreta é recusada" t_senha
t_dir() { m -u alice diretorio | grep -qx alice && m -u alice diretorio | grep -qx bruno; }
teste "diretório do servidor lista Alice e Bruno" t_dir

# ---- TLS / mTLS ----
echo "== TLS e mTLS =="
t_sem() { [ "$(cli curl -s -o /dev/null -w '%{http_code}' --cacert /publico/raiz.pem https://mensageiro.lab:8443/diretorio)" = 400 ]; }
t_tls() { cli sh -c 'echo | openssl s_client -connect mensageiro.lab:8443 -CAfile /publico/raiz.pem 2>&1' > /tmp/sclient.txt
          grep -q 'TLSv1.3' /tmp/sclient.txt && grep -q 'Verification: OK' /tmp/sclient.txt && grep -q ' 2 s:' /tmp/sclient.txt; }
t_tls12() { ! cli sh -c 'echo | openssl s_client -connect mensageiro.lab:8443 -tls1_2 -CAfile /publico/raiz.pem' > /dev/null 2>&1; }
teste "curl sem certificado de cliente é recusado (HTTP 400)" t_sem
teste "TLS 1.3, cadeia verificada com três níveis" t_tls
teste "TLS 1.2 é recusado" t_tls12
teste "conexão com certificado de Alice aceita (mTLS)" m -u alice diretorio

# ---- mensagens ----
echo "== Mensagens =="
T1="Resultado do exame de Maria: glicemia 92 mg/dL"
teste "Alice envia a Bruno" m -u alice enviar bruno "$T1"
t_recebe() { m -u bruno receber | grep -qF "[de alice] $T1"; }
teste "Bruno recebe e lê a mensagem de Alice" t_recebe
teste "Bruno responde a Alice" m -u bruno enviar alice "Recebido, Alice. Obrigado."
t_resp() { m -u alice receber | grep -qF "[de bruno] Recebido, Alice"; }
teste "Alice recebe a resposta de Bruno" t_resp
t_difere() {
    m -u alice enviar bruno "igual" && m -u alice enviar bruno "igual" &&
    cli python -c "
import sqlite3, json
c = sqlite3.connect('/servidor_dados/servidor.db')
r = [json.loads(x[0]) for x in c.execute('SELECT envelope FROM caixa ORDER BY seq DESC LIMIT 2')]
assert r[0]['cifrado'] != r[1]['cifrado'] and r[0]['assinatura'] != r[1]['assinatura']
" && m -u bruno receber > /dev/null
}
teste "mesmo texto produz envelopes completamente diferentes" t_difere

# ---- ataques da Eva ----
echo "== Ataques =="
for c in sem-certificado ac-falsa publicar-como-bruno; do
    teste "ataque $c" m atacar $c
done
teste "ataque ler-servidor" m atacar ler-servidor "glicemia"
for c in adulterar redirecionar repetir falsificar trocar-chave; do
    teste "ataque $c" m atacar $c
done

# ---- revogação ----
echo "== Revogação =="
t_antes() { ! m atacar revogado; }
teste "antes da revogação, Eva consegue conectar" t_antes
serial=$(cli openssl x509 -in /dados/eva/cert.pem -noout -serial | cut -d= -f2)
teste "AC revoga o certificado de Eva e gera nova LCR" ac /ac/scripts/revogar.sh "$serial"
docker compose exec -T proxy nginx -s reload > /dev/null 2>&1
sleep 2
teste "ataque revogado (Eva com certificado revogado)" m atacar revogado

echo
echo "Total: $ok de $total testes aprovados."
[ "$ok" -eq "$total" ]
