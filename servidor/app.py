"""Servidor do mensageiro: guarda chaves públicas e envelopes cifrados.
Não possui nenhuma chave capaz de abrir ou assinar mensagens."""
import hmac
import json
import os
import re
import sqlite3

from flask import Flask, abort, g, jsonify, request

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
DB = os.environ.get("DB_PATH", "/dados/servidor.db")
TOKEN = os.environ["PROXY_TOKEN"]
NOME = re.compile(r"[a-z][a-z0-9]*")


def db():
    c = sqlite3.connect(DB, timeout=10)
    c.executescript(
        "CREATE TABLE IF NOT EXISTS pacotes(id TEXT PRIMARY KEY, pacote TEXT NOT NULL);"
        "CREATE TABLE IF NOT EXISTS caixa(seq INTEGER PRIMARY KEY AUTOINCREMENT,"
        " de TEXT, para TEXT, envelope TEXT, entregue INTEGER DEFAULT 0);"
    )
    return c


@app.before_request
def autenticar():
    # só aceita requisições vindas do proxy, com certificado de cliente validado por ele
    if not hmac.compare_digest(request.headers.get("X-Proxy-Token", ""), TOKEN):
        abort(403)
    if request.headers.get("X-SSL-Client-Verify") != "SUCCESS":
        abort(403)
    m = re.search(r"(?:^|,)CN=([a-z][a-z0-9]*)(?:,|$)", request.headers.get("X-SSL-Client-DN", ""))
    if not m:
        abort(403)
    g.usuario = m.group(1)


@app.errorhandler(Exception)
def erro(e):
    codigo = getattr(e, "code", 500)
    return jsonify(erro=str(getattr(e, "name", "erro"))), codigo


@app.get("/diretorio")
def diretorio():
    c = db()
    ids = [r[0] for r in c.execute("SELECT id FROM pacotes ORDER BY id")]
    c.close()
    return jsonify(usuarios=ids)


@app.get("/pacote/<ident>")
def obter_pacote(ident):
    c = db()
    r = c.execute("SELECT pacote FROM pacotes WHERE id=?", (ident,)).fetchone()
    c.close()
    if not r:
        abort(404)
    return app.response_class(r[0], mimetype="application/json")


@app.put("/pacote/<ident>")
def publicar_pacote(ident):
    pacote = request.get_json(force=True)
    # Alice não pode publicar chaves em nome de Bruno
    if not (ident == g.usuario == pacote["dados"]["id"]):
        abort(403)
    c = db()
    c.execute("INSERT OR REPLACE INTO pacotes(id, pacote) VALUES(?,?)", (ident, json.dumps(pacote)))
    c.commit()
    c.close()
    return jsonify(ok=True)


@app.post("/mensagens")
def enviar():
    env = request.get_json(force=True)
    cab = env["cabecalho"]
    # o remetente do cabeçalho tem de ser o dono do certificado mTLS
    if cab["de"] != g.usuario or not NOME.fullmatch(str(cab["para"])):
        abort(403)
    c = db()
    cur = c.execute("INSERT INTO caixa(de, para, envelope) VALUES(?,?,?)",
                    (cab["de"], cab["para"], json.dumps(env)))
    c.commit()
    seq = cur.lastrowid
    c.close()
    return jsonify(seq=seq), 201


@app.get("/mensagens")
def caixa():
    c = db()
    rows = c.execute("SELECT seq, envelope FROM caixa WHERE para=? AND entregue=0 ORDER BY seq",
                     (g.usuario,)).fetchall()
    c.close()
    return jsonify(mensagens=[{"seq": s, "envelope": json.loads(e)} for s, e in rows])


@app.delete("/mensagens/<int:seq>")
def confirmar(seq):
    c = db()
    c.execute("UPDATE caixa SET entregue=1 WHERE seq=? AND para=?", (seq, g.usuario))
    c.commit()
    c.close()
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
