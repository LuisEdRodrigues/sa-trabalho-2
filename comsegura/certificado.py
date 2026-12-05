import json
import secrets
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature

from . import cripto
from .erros import CertificadoInvalido

CAMPO_ASSINATURA = "assinatura_emissor"


def _agora() -> datetime:
    return datetime.now(timezone.utc)


# Assinar o JSON exige uma forma canônica: mesma ordem de chaves e sem espaços,
# senão o mesmo certificado poderia gerar bytes (e hashes) diferentes.
def _bytes_canonicos(certificado: dict) -> bytes:
    campos = {k: v for k, v in certificado.items() if k != CAMPO_ASSINATURA}
    return json.dumps(
        campos, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


class AutoridadeCertificadora:
    def __init__(self, nome: str, chave_privada=None, certificado_raiz: dict = None):
        self.nome = nome
        self.chave_privada = chave_privada or cripto.gerar_par_rsa()
        self.certificado_raiz = certificado_raiz or self.emitir(
            nome, self.chave_privada.public_key(), dias=3650
        )

    def emitir(
        self, titular: str, chave_publica, dias: int = 365, inicio: datetime = None
    ) -> dict:
        inicio = inicio or _agora()
        certificado = {
            "versao": 1,
            "serial": secrets.token_hex(8),
            "titular": titular,
            "emissor": self.nome,
            "valido_de": inicio.isoformat(timespec="seconds"),
            "valido_ate": (inicio + timedelta(days=dias)).isoformat(timespec="seconds"),
            "algoritmo": "RSA-2048 / RSA-PSS-SHA256",
            "chave_publica": cripto.publica_para_pem(chave_publica),
        }
        digest = cripto.sha256(_bytes_canonicos(certificado))
        assinatura = cripto.assinar_hash(self.chave_privada, digest)
        certificado[CAMPO_ASSINATURA] = cripto.b64(assinatura)
        return certificado


def validar_certificado(
    certificado: dict, raiz: dict, titular_esperado: str = None
) -> None:
    try:
        emissor = certificado["emissor"]
        assinatura = cripto.de_b64(certificado[CAMPO_ASSINATURA])
        valido_de = datetime.fromisoformat(certificado["valido_de"])
        valido_ate = datetime.fromisoformat(certificado["valido_ate"])
        cripto.pem_para_publica(certificado["chave_publica"])
    except (KeyError, ValueError, TypeError) as e:
        raise CertificadoInvalido(f"certificado malformado: {e}") from e

    if emissor != raiz["titular"]:
        raise CertificadoInvalido(
            f"emissor '{emissor}' não é a AC confiável '{raiz['titular']}'"
        )

    chave_ac = cripto.pem_para_publica(raiz["chave_publica"])
    digest = cripto.sha256(_bytes_canonicos(certificado))
    try:
        cripto.verificar_assinatura_hash(chave_ac, assinatura, digest)
    except InvalidSignature:
        raise CertificadoInvalido(
            "assinatura da AC não confere: certificado adulterado ou falsificado"
        ) from None

    agora = _agora()
    if not (valido_de <= agora <= valido_ate):
        raise CertificadoInvalido(
            f"fora da validade ({certificado['valido_de']} a {certificado['valido_ate']})"
        )

    if titular_esperado is not None and certificado["titular"] != titular_esperado:
        raise CertificadoInvalido(
            f"certificado pertence a '{certificado['titular']}', "
            f"não ao remetente '{titular_esperado}'"
        )
