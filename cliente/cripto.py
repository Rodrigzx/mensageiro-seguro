"""Funções criptográficas do mensageiro. Usa apenas a biblioteca 'cryptography'."""
import base64
import hashlib
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_ENC, _PUB = serialization.Encoding, serialization.PublicFormat
_PRIV, _NOENC = serialization.PrivateFormat, serialization.NoEncryption()
NOME = re.compile(r"[a-z][a-z0-9]*")


class ErroSenha(Exception):
    pass


class ErroValidacao(Exception):
    pass


class ChaveAlterada(ErroValidacao):
    pass


class ErroEnvelope(Exception):
    def __init__(self, motivo, detalhe=""):
        super().__init__(motivo)
        self.detalhe = detalhe


def b64(b):
    return base64.b64encode(b).decode()


def unb64(s):
    return base64.b64decode(s)


def canon(d):
    """Serialização determinística (usada como AAD e nas assinaturas)."""
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _pub_raw(chave):
    return chave.public_bytes(_ENC.Raw, _PUB.Raw)


# ---------------------------------------------------------------- Etapa 4: chaves em repouso
def proteger(dados, senha, usuario):
    """AES-256-GCM com chave derivada da senha por scrypt; o usuário entra como AAD."""
    sal, nonce = os.urandom(16), os.urandom(12)
    chave = Scrypt(salt=sal, length=32, n=2**15, r=8, p=1).derive(senha.encode())
    return sal + nonce + AESGCM(chave).encrypt(nonce, dados, usuario.encode())


def abrir_protegido(arquivo, senha, usuario):
    try:
        sal, nonce, cifrado = arquivo[:16], arquivo[16:28], arquivo[28:]
        chave = Scrypt(salt=sal, length=32, n=2**15, r=8, p=1).derive(senha.encode())
        return AESGCM(chave).decrypt(nonce, cifrado, usuario.encode())
    except Exception as e:
        raise ErroSenha() from e


def gerar_chaves():
    return {
        "cert_key": ec.generate_private_key(ec.SECP256R1()),  # certificado (mTLS)
        "ed": Ed25519PrivateKey.generate(),                    # assinatura de mensagens
        "x": X25519PrivateKey.generate(),                      # troca de chaves
    }


def serializar_chaves(c):
    return {
        "cert_key": c["cert_key"].private_bytes(_ENC.PEM, _PRIV.PKCS8, _NOENC).decode(),
        "ed": b64(c["ed"].private_bytes(_ENC.Raw, _PRIV.Raw, _NOENC)),
        "x": b64(c["x"].private_bytes(_ENC.Raw, _PRIV.Raw, _NOENC)),
    }


def carregar_chaves(d):
    return {
        "cert_key": serialization.load_pem_private_key(d["cert_key"].encode(), None),
        "ed": Ed25519PrivateKey.from_private_bytes(unb64(d["ed"])),
        "x": X25519PrivateKey.from_private_bytes(unb64(d["x"])),
    }


def criar_csr(usuario, cert_key):
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, usuario)]))
           .sign(cert_key, hashes.SHA256()))
    return csr.public_bytes(_ENC.PEM)


def forjar_certificado(cn):
    """Usado só no ataque 'ac-falsa': cria uma AC falsa e um certificado com o nome pedido."""
    agora = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_nome = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AC Falsa")])
    ca = (x509.CertificateBuilder().subject_name(ca_nome).issuer_name(ca_nome)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(agora - timedelta(minutes=1)).not_valid_after(agora + timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(ca_key, hashes.SHA256()))
    chave = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(ca.subject).public_key(chave.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(agora - timedelta(minutes=1)).not_valid_after(agora + timedelta(days=1))
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return cert.public_bytes(_ENC.PEM), chave.private_bytes(_ENC.PEM, _PRIV.PKCS8, _NOENC)


# ---------------------------------------------------------------- pacote de chaves públicas
def montar_pacote(usuario, cert_pem, chaves):
    dados = {
        "id": usuario,
        "ed25519": b64(_pub_raw(chaves["ed"].public_key())),
        "x25519": b64(_pub_raw(chaves["x"].public_key())),
        "certificado": cert_pem,
        "publicado_em": datetime.now(timezone.utc).isoformat(),
    }
    c = canon(dados)
    return {
        "dados": dados,
        "assinatura_ed": b64(chaves["ed"].sign(c)),
        # vínculo: a chave do certificado também assina os dados (liga Ed25519/X25519 ao certificado)
        "assinatura_cert": b64(chaves["cert_key"].sign(c, ec.ECDSA(hashes.SHA256()))),
    }


def impressao(pacote):
    d = pacote["dados"]
    return hashlib.sha256(unb64(d["ed25519"]) + unb64(d["x25519"])).hexdigest()


def _lcrs(pem):
    fim = b"-----END X509 CRL-----"
    return [x509.load_pem_x509_crl(p + fim + b"\n") for p in pem.split(fim) if b"BEGIN X509 CRL" in p]


def validar_certificado(cert_pem, cn_esperado, raiz_pem, inter_pem, lcr_pem):
    """Cadeia até a raiz do projeto, validade, tipo de certificado e LCR."""
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
        inter = x509.load_pem_x509_certificate(inter_pem)
        raiz = x509.load_pem_x509_certificate(raiz_pem)
        inter.verify_directly_issued_by(raiz)
        cert.verify_directly_issued_by(inter)
    except Exception as e:
        raise ErroValidacao("cadeia do certificado inválida") from e
    agora = datetime.now(timezone.utc)
    for c in (cert, inter, raiz):
        if not (c.not_valid_before_utc <= agora <= c.not_valid_after_utc):
            raise ErroValidacao("certificado fora da validade")
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cn) != 1 or cn[0].value != cn_esperado:
        raise ErroValidacao("nome comum do certificado não confere")
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound as e:
        raise ErroValidacao("extensões do certificado ausentes") from e
    if ExtendedKeyUsageOID.CLIENT_AUTH not in eku or bc.ca:
        raise ErroValidacao("certificado não é de usuário")
    lcr_ok = False
    for crl in _lcrs(lcr_pem):
        if crl.issuer == inter.subject and crl.is_signature_valid(inter.public_key()):
            if crl.next_update_utc is not None and crl.next_update_utc < agora:
                raise ErroValidacao("LCR expirada")
            lcr_ok = True
            if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
                raise ErroValidacao("certificado revogado")
    if not lcr_ok:
        raise ErroValidacao("LCR da intermediária indisponível")
    return cert


def validar_pacote(pacote, esperado, raiz_pem, inter_pem, lcr_pem):
    """Devolve (Ed25519 pública, X25519 pública) somente se tudo conferir."""
    try:
        d = pacote["dados"]
        assin_ed, assin_cert = unb64(pacote["assinatura_ed"]), unb64(pacote["assinatura_cert"])
        ed_pub = Ed25519PublicKey.from_public_bytes(unb64(d["ed25519"]))
        x_pub = X25519PublicKey.from_public_bytes(unb64(d["x25519"]))
        ident, cert_pem = d["id"], d["certificado"]
    except Exception as e:
        raise ErroValidacao("pacote malformado") from e
    if ident != esperado:
        raise ErroValidacao("identificador do pacote não confere")
    cert = validar_certificado(cert_pem, esperado, raiz_pem, inter_pem, lcr_pem)
    dados = canon(d)
    try:
        cert.public_key().verify(assin_cert, dados, ec.ECDSA(hashes.SHA256()))
    except Exception as e:
        raise ErroValidacao("chaves não vinculadas ao certificado") from e
    try:
        ed_pub.verify(assin_ed, dados)
    except InvalidSignature as e:
        raise ErroValidacao("assinatura do pacote inválida") from e
    return ed_pub, x_pub


# ---------------------------------------------------------------- Etapa 5: envio
def _chave_mensagem(x_priv, efemera_pub, sal, de, para):
    segredo = x_priv.exchange(efemera_pub)
    info = f"mensageiro-v1|{de}|{para}".encode()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=sal, info=info).derive(segredo)


def criar_envelope(remetente, destinatario, texto, ed_priv, x_pub_dest):
    efemera = X25519PrivateKey.generate()                     # chave efêmera, só para esta mensagem
    sal = os.urandom(16)
    chave = _chave_mensagem(efemera, x_pub_dest, sal, remetente, destinatario)
    cab = {
        "versao": 1, "de": remetente, "para": destinatario,
        "id": b64(os.urandom(16)), "momento": int(time.time()),
        "efemera_pub": b64(_pub_raw(efemera.public_key())), "sal": b64(sal),
    }
    cab_b = canon(cab)
    nonce = os.urandom(12)
    cifrado = AESGCM(chave).encrypt(nonce, texto.encode(), cab_b)   # cabeçalho como AAD
    assinatura = ed_priv.sign(cab_b + nonce + cifrado)              # assina o texto cifrado
    del chave, efemera
    return {"cabecalho": cab, "nonce": b64(nonce), "cifrado": b64(cifrado), "assinatura": b64(assinatura)}


# ---------------------------------------------------------------- Etapa 6: recebimento
def decifrar(env, x_priv):
    """Decifra com a chave X25519 informada (falha com ErroEnvelope se não for o destinatário)."""
    try:
        cab = env["cabecalho"]
        efemera = X25519PublicKey.from_public_bytes(unb64(cab["efemera_pub"]))
        chave = _chave_mensagem(x_priv, efemera, unb64(cab["sal"]), cab["de"], cab["para"])
        texto = AESGCM(chave).decrypt(unb64(env["nonce"]), unb64(env["cifrado"]), canon(cab))
    except InvalidTag as e:
        raise ErroEnvelope("falha na decifragem (conteúdo adulterado)") from e
    except Exception as e:
        raise ErroEnvelope("envelope malformado") from e
    return texto.decode()


def receber_envelope(env, usuario, x_priv, obter_ed_pub, vistos):
    """Executa as 6 verificações, na ordem, e só então devolve o texto.
    obter_ed_pub(remetente) deve validar o pacote do remetente (cadeia, validade, LCR, chave fixada)."""
    try:
        cab = env["cabecalho"]
        de, para, mid, momento = cab["de"], cab["para"], cab["id"], cab["momento"]
        nonce, cifrado, assin = unb64(env["nonce"]), unb64(env["cifrado"]), unb64(env["assinatura"])
        if not NOME.fullmatch(de):
            raise ValueError
    except Exception as e:
        raise ErroEnvelope("envelope malformado") from e
    if para != usuario:                                                        # 1
        raise ErroEnvelope("destinatário não confere")
    try:                                                                       # 2
        ed_pub = obter_ed_pub(de)
    except ChaveAlterada as e:
        raise ErroEnvelope("chave do remetente alterada", str(e)) from e
    except ErroValidacao as e:
        raise ErroEnvelope("pacote do remetente inválido", str(e)) from e
    try:                                                                       # 3
        ed_pub.verify(assin, canon(cab) + nonce + cifrado)
    except InvalidSignature as e:
        raise ErroEnvelope("assinatura inválida") from e
    agora = time.time()                                                        # 4
    if not isinstance(momento, (int, float)) or momento > agora + 300 or momento < agora - 7 * 86400:
        raise ErroEnvelope("carimbo de tempo fora da janela aceitável")
    if mid in vistos:                                                          # 5
        raise ErroEnvelope("mensagem repetida")
    return decifrar(env, x_priv)                                               # 6
