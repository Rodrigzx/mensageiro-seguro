#!/usr/bin/env python3
"""Mensageiro seguro: interface de linha de comando.

  mensageiro.py registrar <usuario>
  mensageiro.py -u <usuario> enviar <destinatario> "<texto>" [--aceitar-troca]
  mensageiro.py -u <usuario> receber [--aceitar-troca]
  mensageiro.py -u <usuario> diretorio
  mensageiro.py atacar <cenario> [argumentos]      (executa como a usuária Eva)
"""
import argparse
import copy
import getpass
import http.client
import json
import logging
import os
import re
import shutil
import sqlite3
import ssl
import sys
import tempfile

import cripto
from cripto import b64, unb64
from cryptography.hazmat.primitives import serialization

HOST, PORTA = "mensageiro.lab", 8443
PUBLICO, TROCA, DADOS = "/publico", "/troca", "/dados"
RAIZ, INTER, LCR = f"{PUBLICO}/raiz.pem", f"{PUBLICO}/intermediaria.pem", f"{PUBLICO}/lcr.pem"
DB = os.environ.get("SERVIDOR_DB", "/servidor_dados/servidor.db")   # só usado pelos ataques
NOME = re.compile(r"[a-z][a-z0-9]*")
ERROS_REDE = (ssl.SSLError, OSError, http.client.HTTPException)
log = logging.getLogger("mensageiro")


class ErroUso(Exception):
    pass


# ---------------------------------------------------------------- arquivo de chaves cifrado
def validar_nome(nome):
    if not NOME.fullmatch(nome or ""):
        raise ErroUso("nome de usuário inválido")
    return nome


def pedir_senha(usuario, confirmar=False):
    senha = os.environ.get("SENHA_" + usuario.upper())   # automação dos testes
    if senha:
        return senha
    senha = getpass.getpass(f"Senha de {usuario}: ")
    if confirmar and getpass.getpass("Confirme a senha: ") != senha:
        raise ErroUso("as senhas não conferem")
    return senha


def carregar(usuario, senha):
    try:
        with open(f"{DADOS}/{usuario}/chaves.enc", "rb") as f:
            return json.loads(cripto.abrir_protegido(f.read(), senha, usuario))
    except (OSError, cripto.ErroSenha, ValueError):
        # mesma mensagem para senha errada, arquivo ausente ou corrompido
        raise ErroUso("não foi possível abrir as chaves (senha incorreta ou arquivo inválido)")


def salvar(usuario, senha, estado):
    caminho = f"{DADOS}/{usuario}/chaves.enc"
    with open(caminho + ".tmp", "wb") as f:
        f.write(cripto.proteger(json.dumps(estado).encode(), senha, usuario))
    os.chmod(caminho + ".tmp", 0o600)
    os.replace(caminho + ".tmp", caminho)


class Sessao:
    """Chaves e estado (pins, ids recebidos, mensagens) de um usuário, mais a conexão mTLS."""

    def __init__(self, usuario):
        self.usuario = validar_nome(usuario)
        self.senha = pedir_senha(usuario)
        self.estado = carregar(usuario, self.senha)
        self.chaves = cripto.carregar_chaves(self.estado["chaves"])
        self._ctx = None

    def salvar(self):
        salvar(self.usuario, self.senha, self.estado)

    @property
    def ctx(self):
        if self._ctx is None:
            self._ctx = contexto_mtls(f"{DADOS}/{self.usuario}/cert.pem", self.chaves["cert_key"], self.senha)
        return self._ctx


# ---------------------------------------------------------------- rede (TLS 1.3 + mTLS)
def contexto_base():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)      # confia somente na AC raiz do projeto
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(RAIZ)
    return ctx


def contexto_mtls(cert_path, cert_key, senha):
    ctx = contexto_base()
    with tempfile.TemporaryDirectory() as d:           # a chave sai do arquivo cifrado já protegida por senha
        k = os.path.join(d, "k.pem")
        with open(k, "wb") as f:
            f.write(cert_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.BestAvailableEncryption(senha.encode())))
        ctx.load_cert_chain(cert_path, k, senha)
    return ctx


def chamar(ctx, metodo, caminho, corpo=None):
    conn = http.client.HTTPSConnection(HOST, PORTA, context=ctx, timeout=15)
    try:
        dados = json.dumps(corpo).encode() if corpo is not None else None
        conn.request(metodo, caminho, body=dados, headers={"Content-Type": "application/json"})
        r = conn.getresponse()
        bruto = r.read()
    finally:
        conn.close()
    try:
        return r.status, json.loads(bruto)
    except ValueError:
        return r.status, None


def api(ctx, metodo, caminho, corpo=None):
    try:
        return chamar(ctx, metodo, caminho, corpo)
    except ERROS_REDE as e:
        raise ErroUso(f"conexão recusada ou falhou ({e.__class__.__name__})")


def ler(caminho):
    with open(caminho, "rb") as f:
        return f.read()


def confirmar_troca(quem, antiga, nova, aceitar, interativo):
    print(f"ALERTA: as chaves de {quem} mudaram desde o primeiro contato!\n"
          f"  fixada: {antiga}\n  atual:  {nova}", file=sys.stderr)
    if aceitar:
        return True
    if interativo and sys.stdin.isatty():
        return input("Aceitar a nova chave? (digite 'sim'): ").strip().lower() == "sim"
    return False


def obter_pacote(sessao, quem, aceitar_troca=False, interativo=False):
    """Baixa o pacote, confere a chave fixada, valida tudo localmente e fixa a impressão digital."""
    st, pacote = api(sessao.ctx, "GET", f"/pacote/{quem}")
    if st != 200 or not isinstance(pacote, dict):
        raise cripto.ErroValidacao(f"pacote de {quem} não encontrado")
    try:
        impressao = cripto.impressao(pacote)
    except Exception as e:
        raise cripto.ErroValidacao("pacote malformado") from e
    antiga = sessao.estado["pins"].get(quem)
    if antiga and antiga != impressao:
        if not confirmar_troca(quem, antiga, impressao, aceitar_troca, interativo):
            raise cripto.ChaveAlterada(f"chaves de {quem} diferentes das fixadas")
    chaves = cripto.validar_pacote(pacote, quem, ler(RAIZ), ler(INTER), ler(LCR))
    sessao.estado["pins"][quem] = impressao
    return chaves


# ---------------------------------------------------------------- comandos
def cmd_registrar(usuario):
    validar_nome(usuario)
    arq = f"{DADOS}/{usuario}/chaves.enc"
    if not os.path.exists(arq):
        senha = pedir_senha(usuario, confirmar=True)
        chaves = cripto.gerar_chaves()
        salvar(usuario, senha, {"chaves": cripto.serializar_chaves(chaves), "pins": {}, "vistos": [], "mensagens": []})
        with open(f"{TROCA}/{usuario}.csr", "wb") as f:
            f.write(cripto.criar_csr(usuario, chaves["cert_key"]))
        print(f"Chaves geradas (arquivo cifrado) e CSR enviado em {TROCA}/{usuario}.csr.")
        print(f"Peça a emissão à AC (ac: emitir.sh usuario {usuario}) e execute 'registrar {usuario}' de novo.")
        return 0
    cert_origem = f"{TROCA}/{usuario}.pem"
    if not os.path.exists(cert_origem):
        raise ErroUso("certificado ainda não emitido pela AC")
    s = Sessao(usuario)
    cripto.validar_certificado(ler(cert_origem).decode(), usuario, ler(RAIZ), ler(INTER), ler(LCR))
    shutil.copy(cert_origem, f"{DADOS}/{usuario}/cert.pem")
    pacote = cripto.montar_pacote(usuario, ler(cert_origem).decode(), s.chaves)
    st, _ = api(s.ctx, "PUT", f"/pacote/{usuario}", pacote)
    if st != 200:
        raise ErroUso(f"servidor recusou a publicação (HTTP {st})")
    print(f"Pacote de chaves de {usuario} publicado.")
    return 0


def cmd_diretorio(usuario):
    s = Sessao(usuario)
    st, corpo = api(s.ctx, "GET", "/diretorio")
    if st != 200:
        raise ErroUso(f"servidor recusou (HTTP {st})")
    print("\n".join(corpo["usuarios"]))
    return 0


def cmd_enviar(usuario, destinatario, texto, aceitar_troca):
    validar_nome(destinatario)
    s = Sessao(usuario)
    try:
        _, x_dest = obter_pacote(s, destinatario, aceitar_troca, interativo=True)
    except cripto.ErroValidacao as e:
        raise ErroUso(f"envio interrompido: {e}")
    s.salvar()
    env = cripto.criar_envelope(usuario, destinatario, texto, s.chaves["ed"], x_dest)
    st, _ = api(s.ctx, "POST", "/mensagens", env)
    if st != 201:
        raise ErroUso(f"servidor recusou o envio (HTTP {st})")
    print(f"Mensagem enviada a {destinatario}.")
    return 0


def receber(usuario, aceitar_troca=False):
    """Baixa, verifica e decifra. Devolve uma lista de resultados (aceitas e descartadas)."""
    s = Sessao(usuario)
    st, corpo = api(s.ctx, "GET", "/mensagens")
    if st != 200:
        raise ErroUso(f"servidor recusou (HTTP {st})")
    resultados = []
    for item in corpo["mensagens"]:
        seq, env = item["seq"], item["envelope"]
        try:
            texto = cripto.receber_envelope(
                env, usuario, s.chaves["x"],
                lambda r: obter_pacote(s, r, aceitar_troca)[0], set(s.estado["vistos"]))
            cab = env["cabecalho"]
            s.estado["vistos"].append(cab["id"])
            s.estado["mensagens"].append({"de": cab["de"], "momento": cab["momento"], "texto": texto})
            resultados.append({"seq": seq, "ok": True, "de": cab["de"], "texto": texto})
        except cripto.ErroEnvelope as e:
            log.warning("%s descartou envelope %s: %s (%s)", usuario, seq, e, e.detalhe)
            resultados.append({"seq": seq, "ok": False, "motivo": str(e)})
        api(s.ctx, "DELETE", f"/mensagens/{seq}")
    s.salvar()
    return resultados


def cmd_receber(usuario, aceitar_troca):
    resultados = receber(usuario, aceitar_troca)
    for r in resultados:
        if r["ok"]:
            print(f"[de {r['de']}] {r['texto']}")
        else:
            print(f"[descartada #{r['seq']}] {r['motivo']}")
    if not resultados:
        print("Nenhuma mensagem nova.")
    return 0


# ---------------------------------------------------------------- Etapa 7: ataques da Eva
def resultado(nome, bloqueado, motivo):
    print(f"[ataque {nome}] {'BLOQUEADO' if bloqueado else 'NÃO BLOQUEADO'} — {motivo}")
    return 0 if bloqueado else 1


def _db():
    # simula um servidor invadido: acesso direto ao volume do servidor
    return sqlite3.connect(DB, timeout=10)


def _injetar(para, de, env):
    c = _db()
    cur = c.execute("INSERT INTO caixa(de, para, envelope, entregue) VALUES(?,?,?,0)", (de, para, json.dumps(env)))
    c.commit()
    seq = cur.lastrowid
    c.close()
    return seq


def _envelope_base(de, para, entregue=None):
    """Envelope legítimo mais antigo de 'de' para 'para' guardado no servidor."""
    c = _db()
    sql = "SELECT envelope FROM caixa WHERE de=? AND para=?" + (" AND entregue=?" if entregue is not None else "")
    args = (de, para) + ((entregue,) if entregue is not None else ())
    row = c.execute(sql + " ORDER BY seq LIMIT 1", args).fetchone()
    c.close()
    if not row:
        raise ErroUso(f"não há envelope de {de} para {para} no servidor; troque mensagens antes")
    return json.loads(row[0])


def _vitima_recebe(usuario, seq):
    for r in receber(usuario):
        if r["seq"] == seq:
            return r
    raise ErroUso("a vítima não recebeu o envelope injetado")


def _recusou(r, motivo):
    return not r["ok"] and r["motivo"] == motivo


def atq_sem_certificado():
    try:
        st, _ = chamar(contexto_base(), "GET", "/diretorio")
    except ERROS_REDE as e:
        return resultado("sem-certificado", True, f"conexão recusada pelo proxy ({e.__class__.__name__})")
    return resultado("sem-certificado", st >= 400, f"proxy respondeu HTTP {st} (certificado de cliente exigido)")


def atq_ac_falsa():
    cert, chave = cripto.forjar_certificado("alice")
    ctx = contexto_base()
    with tempfile.TemporaryDirectory() as d:
        with open(f"{d}/c.pem", "wb") as f:
            f.write(cert)
        with open(f"{d}/k.pem", "wb") as f:
            f.write(chave)
        ctx.load_cert_chain(f"{d}/c.pem", f"{d}/k.pem")
    try:
        st, _ = chamar(ctx, "GET", "/diretorio")
    except ERROS_REDE as e:
        return resultado("ac-falsa", True, f"conexão recusada pelo proxy ({e.__class__.__name__})")
    return resultado("ac-falsa", st >= 400, f"proxy respondeu HTTP {st} (certificado de AC desconhecida)")


def atq_publicar_como_bruno():
    eva = Sessao("eva")
    pacote = cripto.montar_pacote("bruno", ler(f"{DADOS}/eva/cert.pem").decode(), eva.chaves)
    st, _ = api(eva.ctx, "PUT", "/pacote/bruno", pacote)
    return resultado("publicar-como-bruno", st == 403, f"servidor respondeu HTTP {st} (certificado é de eva)")


def atq_ler_servidor(trecho=None):
    eva = Sessao("eva")
    c = _db()
    envs = [json.loads(r[0]) for r in c.execute("SELECT envelope FROM caixa")]
    c.close()
    if not envs:
        return resultado("ler-servidor", False, "nenhum envelope no servidor para analisar")
    print(f"  amostra do que o servidor guarda: cifrado={envs[0]['cifrado'][:48]}...")
    legivel = bool(trecho) and trecho.encode() in ler(DB)
    decifrados = 0
    for env in envs:
        try:
            cripto.decifrar(env, eva.chaves["x"])
            decifrados += 1
        except cripto.ErroEnvelope:
            pass
    ok = not legivel and decifrados == 0
    return resultado("ler-servidor", ok, f"{len(envs)} envelopes lidos; nenhum texto legível, nenhum decifrável")


def atq_adulterar():
    base = _envelope_base("alice", "bruno")
    e1 = copy.deepcopy(base)                       # um byte do texto cifrado
    c = bytearray(unb64(e1["cifrado"]))
    c[0] ^= 1
    e1["cifrado"] = b64(bytes(c))
    e2 = copy.deepcopy(base)                       # um campo do cabeçalho
    e2["cabecalho"]["momento"] += 1
    rs = [_vitima_recebe("bruno", _injetar("bruno", "alice", e)) for e in (e1, e2)]
    ok = all(_recusou(r, "assinatura inválida") for r in rs)
    return resultado("adulterar", ok, "Bruno recusou: " + "; ".join(r.get("motivo", "ACEITA") for r in rs))


def atq_redirecionar():
    env = copy.deepcopy(_envelope_base("alice", "bruno"))
    env["cabecalho"]["para"] = "eva"
    r1 = _vitima_recebe("bruno", _injetar("bruno", "alice", env))   # entregue a quem não é o destinatário
    r2 = _vitima_recebe("eva", _injetar("eva", "alice", env))       # a própria Eva tenta ler
    ok = _recusou(r1, "destinatário não confere") and _recusou(r2, "assinatura inválida")
    return resultado("redirecionar", ok, f"Bruno: {r1.get('motivo', 'ACEITA')}; Eva: {r2.get('motivo', 'ACEITA')}")


def atq_repetir():
    env = _envelope_base("alice", "bruno", entregue=1)
    r = _vitima_recebe("bruno", _injetar("bruno", "alice", env))
    return resultado("repetir", _recusou(r, "mensagem repetida"), r.get("motivo", "ACEITA"))


def atq_falsificar():
    eva = Sessao("eva")
    try:
        _, x_bruno = obter_pacote(eva, "bruno", aceitar_troca=True)
    except cripto.ErroValidacao as e:
        raise ErroUso(f"não foi possível obter o pacote de bruno: {e}")
    env = cripto.criar_envelope("alice", "bruno", "mensagem falsa da Eva", eva.chaves["ed"], x_bruno)
    st, _ = api(eva.ctx, "POST", "/mensagens", env)               # remetente 'alice' com certificado de eva
    r = _vitima_recebe("bruno", _injetar("bruno", "alice", env))  # servidor comprometido aceita
    ok = st == 403 and _recusou(r, "assinatura inválida")
    return resultado("falsificar", ok, f"servidor recusou o envio (HTTP {st}); com servidor invadido, Bruno recusou: {r.get('motivo', 'ACEITA')}")


def atq_trocar_chave():
    eva, alice = Sessao("eva"), Sessao("alice")
    c = _db()
    orig = c.execute("SELECT pacote FROM pacotes WHERE id='bruno'").fetchone()
    if not orig:
        raise ErroUso("bruno ainda não publicou o pacote de chaves")
    falso = cripto.montar_pacote("bruno", ler(f"{DADOS}/eva/cert.pem").decode(), eva.chaves)
    c.execute("UPDATE pacotes SET pacote=? WHERE id='bruno'", (json.dumps(falso),))
    c.commit()
    try:
        try:
            obter_pacote(alice, "bruno")
        except cripto.ChaveAlterada:
            return resultado("trocar-chave", True, "alerta de chave alterada no cliente de Alice")
        except cripto.ErroValidacao as e:
            return resultado("trocar-chave", True, f"pacote rejeitado pelo cliente de Alice ({e})")
        return resultado("trocar-chave", False, "Alice aceitou o pacote falso")
    finally:
        c.execute("UPDATE pacotes SET pacote=? WHERE id='bruno'", orig)
        c.commit()
        c.close()


def atq_revogado():
    eva = Sessao("eva")
    try:
        st, _ = chamar(eva.ctx, "GET", "/diretorio")
    except ERROS_REDE as e:
        return resultado("revogado", True, f"conexão recusada pelo proxy ({e.__class__.__name__}): certificado na LCR")
    return resultado("revogado", st >= 400, f"proxy respondeu HTTP {st}" + (" (certificado revogado pela LCR)" if st >= 400 else ": a conexão foi aceita"))


ATAQUES = {
    "sem-certificado": atq_sem_certificado, "ac-falsa": atq_ac_falsa,
    "publicar-como-bruno": atq_publicar_como_bruno, "ler-servidor": atq_ler_servidor,
    "adulterar": atq_adulterar, "redirecionar": atq_redirecionar, "repetir": atq_repetir,
    "falsificar": atq_falsificar, "trocar-chave": atq_trocar_chave, "revogado": atq_revogado,
}


# ---------------------------------------------------------------- main
def main():
    p = argparse.ArgumentParser(description="Mensageiro seguro")
    p.add_argument("-u", "--usuario", default=os.environ.get("MENSAGEIRO_USUARIO"))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("registrar").add_argument("quem")
    e = sub.add_parser("enviar")
    e.add_argument("destinatario")
    e.add_argument("texto")
    e.add_argument("--aceitar-troca", action="store_true")
    r = sub.add_parser("receber")
    r.add_argument("--aceitar-troca", action="store_true")
    sub.add_parser("diretorio")
    a = sub.add_parser("atacar")
    a.add_argument("cenario", choices=sorted(ATAQUES))
    a.add_argument("extra", nargs="*")
    args = p.parse_args()

    try:
        logging.basicConfig(filename=f"{DADOS}/cliente.log", level=logging.INFO,
                            format="%(asctime)s %(levelname)s %(message)s")
    except OSError:
        pass
    try:
        if args.cmd == "registrar":
            return cmd_registrar(args.quem)
        if args.cmd == "atacar":
            return ATAQUES[args.cenario](*args.extra)
        if not args.usuario:
            raise ErroUso("informe o usuário com -u <usuario>")
        if args.cmd == "enviar":
            return cmd_enviar(args.usuario, args.destinatario, args.texto, args.aceitar_troca)
        if args.cmd == "receber":
            return cmd_receber(args.usuario, args.aceitar_troca)
        return cmd_diretorio(args.usuario)
    except ErroUso as e:
        print(f"erro: {e}", file=sys.stderr)
        return 1
    except cripto.ErroValidacao as e:
        print(f"erro: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
