# Mensageiro Seguro com Docker

Projeto final de Criptografia Aplicada — PUC Goiás. Autor: Gabriel Rodrigues do Vale (matrícula 20241002802014).

Mensageiro com cifragem de ponta a ponta e assinatura digital, servido somente por HTTPS com mTLS, sobre uma AC própria (raiz + intermediária). Quatro serviços Docker: `ac`, `servidor`, `proxy` (nginx) e `cliente`.

## Como subir e testar

```bash
cp .env.example .env          # senhas do laboratório; o .env não é versionado
docker compose up -d --build
./testar.sh                   # recria a AC do zero, registra usuários, troca mensagens e executa os ataques
```

O `testar.sh` imprime `OK` ou `FALHOU` por teste e o total no final.

### Passo a passo manual

```bash
docker compose exec ac /ac/scripts/criar_raiz.sh
docker compose exec ac /ac/scripts/criar_intermediaria.sh
docker compose exec ac /ac/scripts/emitir.sh servidor
docker compose restart proxy

# registro (1ª vez gera chaves e CSR; a AC emite; 2ª vez publica o pacote de chaves)
docker compose exec cliente python mensageiro.py registrar alice
docker compose exec ac /ac/scripts/emitir.sh usuario alice
docker compose exec cliente python mensageiro.py registrar alice
# (idem para bruno e eva)

docker compose exec cliente python mensageiro.py -u alice enviar bruno "texto"
docker compose exec cliente python mensageiro.py -u bruno receber
docker compose exec cliente python mensageiro.py atacar adulterar     # ou outro cenário da Etapa 7

# revogação: pegar o serial do certificado, revogar e recarregar o proxy
docker compose exec cliente openssl x509 -in /dados/eva/cert.pem -noout -serial
docker compose exec ac /ac/scripts/revogar.sh <serial>
docker compose exec proxy nginx -s reload
docker compose exec cliente python mensageiro.py atacar revogado
```

As senhas dos usuários vêm das variáveis `SENHA_ALICE`, `SENHA_BRUNO` e `SENHA_EVA` (do `.env`); se não existirem, o cliente pergunta.
Cenários de ataque: `sem-certificado`, `ac-falsa`, `publicar-como-bruno`, `ler-servidor`, `adulterar`, `redirecionar`, `repetir`, `falsificar`, `trocar-chave`, `revogado`.

## Estrutura

```
docker-compose.yml  .env.example  testar.sh
ac/       Dockerfile, openssl/{raiz,intermediaria}.cnf, scripts/{criar_raiz,criar_intermediaria,emitir,revogar,gerar_lcr}.sh
proxy/    nginx.conf          TLS 1.3, ssl_verify_client on, ssl_crl (raiz + intermediária)
servidor/ app.py              Flask + SQLite; só guarda dados públicos e envelopes cifrados
cliente/  mensageiro.py (CLI), cripto.py (criptografia)
```

## Decisões de projeto

- **Isolamento**: só o `proxy` publica porta (8443). O `servidor` usa `expose`. Além de exigir `X-SSL-Client-Verify: SUCCESS`, o servidor exige um token do proxy (`PROXY_TOKEN`), para que outro contêiner da rede não consiga forjar os cabeçalhos de identidade.
- **Chaves**: a chave da raiz só é usada em `criar_raiz.sh` e `criar_intermediaria.sh`; a emissão e a revogação usam a intermediária. Todas as chaves privadas em disco são protegidas por senha (chaves das ACs e do servidor com AES-256; chaves dos usuários em arquivo único AES-256-GCM com chave derivada por scrypt, n=2^15, r=8, p=1, sal de 16 bytes, usuário como AAD).
- **Certificados**: raiz ECDSA P-384 (10 anos), intermediária P-256 com `pathlen:0`, servidor com SAN `mensageiro.lab` (90 dias), usuários com `clientAuth` e e-mail no SAN. A emissão recusa CSR com assinatura inválida ou com `CA:TRUE`. O par de chaves do certificado de usuário é gerado no cliente; só o CSR vai para a AC.
- **Pacote de chaves**: JSON com id, chave Ed25519, chave X25519, certificado e data, assinado com Ed25519 e também com a chave do certificado (vínculo). O cliente valida cadeia, validade, LCR, nome comum e as duas assinaturas, sem confiar no servidor.
- **Chave fixada**: a impressão digital (SHA-256 das chaves públicas) é guardada no arquivo cifrado do usuário no primeiro contato. Se mudar, o cliente alerta; `enviar` pede confirmação (ou `--aceitar-troca`) e `receber` descarta a mensagem.

### Justificativas pedidas na Etapa 5

- **Chave X25519 efêmera por mensagem**: o vazamento da chave de uma mensagem (ou da chave de longo prazo do remetente) não expõe as outras mensagens, e cada mensagem tem uma chave AES diferente.
- **Cabeçalho como AAD, e não cifrado**: o servidor precisa ler o destinatário para entregar o envelope, então o cabeçalho fica em claro; como AAD, qualquer alteração nele (destinatário, id, carimbo) faz a decifragem GCM falhar, o que impede redirecionar ou reaproveitar o envelope.
- **Assinatura sobre o texto cifrado**: permite verificar autenticidade e integridade antes de decifrar, sem gastar processamento com envelopes forjados e sem que erros de decifragem sirvam de oráculo. A assinatura cobre cabeçalho, nonce e cifrado.
- **Remetente e destinatário no `info` da HKDF**: vincula a chave AES à conversa específica (`mensageiro-v1|remetente|destinatario`), de modo que o mesmo segredo não serve para outro par de usuários nem para outro contexto.

### Ordem das verificações no recebimento (Etapa 6)

1 destinatário do cabeçalho; 2 pacote do remetente (cadeia, validade, LCR, chave fixada); 3 assinatura Ed25519; 4 janela do carimbo (5 min no futuro, 7 dias no passado); 5 id já recebido (registro local); 6 decifragem AES-GCM com o cabeçalho como AAD. O id só é registrado após a decifragem bem-sucedida. Envelopes descartados são confirmados ao servidor e o motivo vai para `/dados/cliente.log`.

## Limitações

- **Metadados visíveis**: o servidor (provedor de nuvem e TI) vê quem fala com quem, quando e o tamanho das mensagens. Esconder isso exige técnicas fora do escopo deste trabalho.
- O proxy carrega a LCR ao iniciar; depois de revogar, é preciso `nginx -s reload` (o `testar.sh` faz isso).
- Os ataques `ler-servidor`, `adulterar`, `redirecionar`, `repetir`, `falsificar` e `trocar-chave` simulam um servidor invadido acessando diretamente o volume do servidor (montado no contêiner `cliente` só para isso) e usam as senhas do `.env` para simular o lado da vítima.
- Vídeo de demonstração e extensões opcionais não fazem parte deste repositório.
