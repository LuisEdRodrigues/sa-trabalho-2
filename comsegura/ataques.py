import copy

from . import cripto


def _inverter_byte(texto_b64: str, posicao: int = 0) -> str:
    dados = bytearray(cripto.de_b64(texto_b64))
    dados[posicao] ^= 0x01
    return cripto.b64(bytes(dados))


def adulterar_mensagem_cifrada(pacote: dict) -> dict:
    p = copy.deepcopy(pacote)
    p["mensagem_cifrada"] = _inverter_byte(p["mensagem_cifrada"])
    return p


def adulterar_hash(pacote: dict, nova_mensagem: str) -> dict:
    p = copy.deepcopy(pacote)
    p["hash_sha256"] = cripto.sha256(nova_mensagem.encode()).hex()
    return p


def adulterar_assinatura(pacote: dict) -> dict:
    p = copy.deepcopy(pacote)
    p["assinatura"] = _inverter_byte(p["assinatura"], posicao=10)
    return p


def adulterar_certificado(pacote: dict, campo: str, valor) -> dict:
    p = copy.deepcopy(pacote)
    p["certificado_remetente"][campo] = valor
    return p


def forjar_pacote(atacante, certificado_vitima: dict, certificado_destino: dict, mensagem: str) -> dict:
    texto = mensagem.encode()
    digest = cripto.sha256(texto)
    chave_aes = cripto.gerar_chave_aes()
    iv, cifrado = cripto.cifrar_aes(chave_aes, texto)
    destino = cripto.pem_para_publica(certificado_destino["chave_publica"])
    return {
        "remetente": certificado_vitima["titular"],
        "destinatario": certificado_destino["titular"],
        "certificado_remetente": certificado_vitima,
        "chave_aes_cifrada": cripto.b64(cripto.cifrar_rsa(destino, chave_aes)),
        "iv": cripto.b64(iv),
        "mensagem_cifrada": cripto.b64(cifrado),
        "hash_sha256": digest.hex(),
        "assinatura": cripto.b64(cripto.assinar_hash(atacante.chave_privada, digest)),
    }
