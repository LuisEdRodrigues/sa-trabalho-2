import json
from pathlib import Path

from . import cripto
from .certificado import AutoridadeCertificadora
from .usuario import Usuario

PASTA_DADOS = Path("dados")


def salvar_json(caminho: Path, dados: dict) -> None:
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text(json.dumps(dados, indent=2, ensure_ascii=False), encoding="utf-8")


def ler_json(caminho: Path) -> dict:
    return json.loads(Path(caminho).read_text(encoding="utf-8"))


# Chaves privadas em PEM sem senha: aceitável só por ser uma simulação local.
def salvar_ac(ac: AutoridadeCertificadora, pasta: Path = PASTA_DADOS) -> None:
    destino = pasta / "ac"
    destino.mkdir(parents=True, exist_ok=True)
    (destino / "chave_privada.pem").write_text(cripto.privada_para_pem(ac.chave_privada))
    salvar_json(destino / "certificado_raiz.json", ac.certificado_raiz)


def carregar_ac(pasta: Path = PASTA_DADOS) -> AutoridadeCertificadora:
    raiz = ler_json(pasta / "ac" / "certificado_raiz.json")
    chave = cripto.pem_para_privada((pasta / "ac" / "chave_privada.pem").read_text())
    return AutoridadeCertificadora(raiz["titular"], chave, raiz)


def carregar_raiz(pasta: Path = PASTA_DADOS) -> dict:
    return ler_json(pasta / "ac" / "certificado_raiz.json")


def salvar_usuario(usuario: Usuario, pasta: Path = PASTA_DADOS) -> None:
    destino = pasta / usuario.nome.lower()
    destino.mkdir(parents=True, exist_ok=True)
    (destino / "chave_privada.pem").write_text(cripto.privada_para_pem(usuario.chave_privada))
    salvar_json(destino / "certificado.json", usuario.certificado)


def carregar_usuario(nome: str, pasta: Path = PASTA_DADOS) -> Usuario:
    origem = pasta / nome.lower()
    if not origem.exists():
        raise FileNotFoundError(f"usuário '{nome}' não existe; rode 'python main.py setup'")
    certificado = ler_json(origem / "certificado.json")
    return Usuario(
        nome=certificado["titular"],
        chave_privada=cripto.pem_para_privada((origem / "chave_privada.pem").read_text()),
        certificado=certificado,
    )
