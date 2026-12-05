class ErroSeguranca(Exception):
    pass


class CertificadoInvalido(ErroSeguranca):
    pass


class AssinaturaInvalida(ErroSeguranca):
    pass


class IntegridadeViolada(ErroSeguranca):
    pass


class FalhaDecifragem(ErroSeguranca):
    pass
