import base64
import hashlib
import os

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives.asymmetric import rsa, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

TAMANHO_CHAVE_AES = 32
TAMANHO_CHAVE_RSA = 2048


def b64(dados: bytes) -> str:
    return base64.b64encode(dados).decode()


def de_b64(texto: str) -> bytes:
    return base64.b64decode(texto, validate=True)


def sha256(dados: bytes) -> bytes:
    return hashlib.sha256(dados).digest()


def gerar_chave_aes() -> bytes:
    return os.urandom(TAMANHO_CHAVE_AES)


# AES-CBC e não AES-GCM de propósito: o GCM já detectaria a adulteração sozinho
# e o SHA-256 + assinatura (que o enunciado pede) nunca chegariam a ser testados.
def cifrar_aes(chave: bytes, texto: bytes) -> tuple[bytes, bytes]:
    iv = os.urandom(16)
    preenchedor = padding.PKCS7(128).padder()
    dados = preenchedor.update(texto) + preenchedor.finalize()
    cifrador = Cipher(algorithms.AES(chave), modes.CBC(iv)).encryptor()
    return iv, cifrador.update(dados) + cifrador.finalize()


def decifrar_aes(chave: bytes, iv: bytes, cifrado: bytes) -> bytes:
    decifrador = Cipher(algorithms.AES(chave), modes.CBC(iv)).decryptor()
    dados = decifrador.update(cifrado) + decifrador.finalize()
    removedor = padding.PKCS7(128).unpadder()
    return removedor.update(dados) + removedor.finalize()


def gerar_par_rsa() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=TAMANHO_CHAVE_RSA)


_OAEP = rsa_padding.OAEP(
    mgf=rsa_padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
)
_PSS = rsa_padding.PSS(
    mgf=rsa_padding.MGF1(hashes.SHA256()), salt_length=rsa_padding.PSS.MAX_LENGTH
)


def cifrar_rsa(chave_publica: rsa.RSAPublicKey, dados: bytes) -> bytes:
    return chave_publica.encrypt(dados, _OAEP)


def decifrar_rsa(chave_privada: rsa.RSAPrivateKey, cifrado: bytes) -> bytes:
    return chave_privada.decrypt(cifrado, _OAEP)


# Prehashed: assina o digest SHA-256 já calculado, em vez de a lib re-hashear
# a mensagem por dentro; deixa visível que o que se assina é o hash.
def assinar_hash(chave_privada: rsa.RSAPrivateKey, digest: bytes) -> bytes:
    return chave_privada.sign(digest, _PSS, utils.Prehashed(hashes.SHA256()))


def verificar_assinatura_hash(
    chave_publica: rsa.RSAPublicKey, assinatura: bytes, digest: bytes
) -> None:
    chave_publica.verify(assinatura, digest, _PSS, utils.Prehashed(hashes.SHA256()))


def publica_para_pem(chave: rsa.RSAPublicKey) -> str:
    return chave.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def pem_para_publica(pem: str) -> rsa.RSAPublicKey:
    return serialization.load_pem_public_key(pem.encode())


def privada_para_pem(chave: rsa.RSAPrivateKey) -> str:
    return chave.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def pem_para_privada(pem: str) -> rsa.RSAPrivateKey:
    return serialization.load_pem_private_key(pem.encode(), password=None)
