# Lista do Bloqueador DNS

Este repositório gera, toda semana, a lista de bloqueio de anúncios usada por uma
placa ESP32-C3 em casa. A placa baixa a lista sozinha, sem precisar do PC.

- `fontes.json`: listas públicas usadas (StevenBlack e HaGeZi Pro). Edite para mudar.
- `gerar.py` + `nucleo.py`: baixam as fontes e geram `lista.bin` (hashes) e `lista.json` (data e resumo).
- `.github/workflows/lista.yml`: roda todo domingo às 3h (Brasília) e publica no ramo `listas`.

Endereço que a placa usa:
`https://raw.githubusercontent.com/<usuario>/<repositorio>/listas/lista.bin`

O repositório não tem nada pessoal: os domínios liberados/bloqueados da casa ficam só na placa.
