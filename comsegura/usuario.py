from dataclasses import dataclass, field

from . import cripto


@dataclass
class Usuario:
    nome: str
    chave_privada: object = field(default_factory=cripto.gerar_par_rsa, repr=False)
    certificado: dict = None

    @property
    def chave_publica(self):
        return self.chave_privada.public_key()
