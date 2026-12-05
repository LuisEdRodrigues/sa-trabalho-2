import copy
import hmac

from cryptography.exceptions import InvalidSignature

from . import cripto
from .certificado import validar_certificado
from .erros import AssinaturaInvalida, FalhaDecifragem, IntegridadeViolada
from .usuario import Usuario


def enviar(remetente: Usuario, certificado_destinatario: dict, raiz: dict, mensagem: str) -> dict:
    # Alice também confere o certificado do Bob: sem isso, um atacante poderia
    # entregar a própria chave pública e ler a mensagem (man-in-the-middle).
    validar_certificado(certificado_destinatario, raiz)
    chave_publica_destino = cripto.pem_para_publica(certificado_destinatario["chave_publica"])

    texto = mensagem.encode("utf-8")
    digest = cripto.sha256(texto)
    assinatura = cripto.assinar_hash(remetente.chave_privada, digest)

    chave_aes = cripto.gerar_chave_aes()
    iv, cifrado = cripto.cifrar_aes(chave_aes, texto)
    chave_aes_cifrada = cripto.cifrar_rsa(chave_publica_destino, chave_aes)

    return {
        "remetente": remetente.nome,
        "destinatario": certificado_destinatario["titular"],
        "certificado_remetente": copy.deepcopy(remetente.certificado),
        "chave_aes_cifrada": cripto.b64(chave_aes_cifrada),
        "iv": cripto.b64(iv),
        "mensagem_cifrada": cripto.b64(cifrado),
        "hash_sha256": digest.hex(),
        "assinatura": cripto.b64(assinatura),
    }


def receber(destinatario: Usuario, pacote: dict, raiz: dict, log=None) -> str:
    log = log or (lambda *_: None)

    remetente = pacote["remetente"]
    certificado = pacote["certificado_remetente"]
    validar_certificado(certificado, raiz, titular_esperado=remetente)
    log("certificado", f"certificado de {remetente} válido, assinado por {certificado['emissor']}")

    # A assinatura cobre o hash, não a cifra: um hash forjado cai aqui, antes de
    # decifrar; já a cifra adulterada só é pega depois, ao recalcular o hash.
    chave_remetente = cripto.pem_para_publica(certificado["chave_publica"])
    try:
        hash_recebido = bytes.fromhex(pacote["hash_sha256"])
        assinatura = cripto.de_b64(pacote["assinatura"])
        cripto.verificar_assinatura_hash(chave_remetente, assinatura, hash_recebido)
    except (InvalidSignature, ValueError) as e:
        raise AssinaturaInvalida(
            f"a assinatura não corresponde ao hash usando a chave pública de {remetente}"
        ) from e
    log("assinatura", f"assinatura confere com a chave pública de {remetente}")

    try:
        chave_aes = cripto.decifrar_rsa(
            destinatario.chave_privada, cripto.de_b64(pacote["chave_aes_cifrada"])
        )
    except ValueError as e:
        raise FalhaDecifragem(
            f"a chave AES não pôde ser aberta com a chave privada de {destinatario.nome}"
        ) from e
    log("chave", "chave AES recuperada com a chave privada RSA")

    try:
        texto = cripto.decifrar_aes(
            chave_aes, cripto.de_b64(pacote["iv"]), cripto.de_b64(pacote["mensagem_cifrada"])
        )
    except ValueError as e:
        raise IntegridadeViolada("o conteúdo cifrado foi corrompido (padding inválido)") from e
    log("decifragem", "mensagem decifrada com AES-256-CBC")

    hash_calculado = cripto.sha256(texto)
    if not hmac.compare_digest(hash_calculado, hash_recebido):
        raise IntegridadeViolada(
            f"hash calculado {hash_calculado.hex()[:16]}... "
            f"difere do recebido {hash_recebido.hex()[:16]}..."
        )
    log("hash", f"SHA-256 confere: {hash_calculado.hex()[:16]}...")

    try:
        return texto.decode("utf-8")
    except UnicodeDecodeError as e:
        raise IntegridadeViolada("mensagem decifrada não é texto válido") from e
