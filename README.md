# Escáner de Puertos con Información de Ataque/Defensa

Script en Python que realiza un escaneo de puertos específicos usando `nmap` y proporciona información detallada sobre métodos de ataque y defensa para cada puerto abierto. Ideal para equipos **Red Team** (conocimiento de vectores de ataque) y **Blue Team** (medidas de defensa).

## Características

- Escanea puertos comunes (21, 22, 23, 25, 53, 80, 135, 139, 389, 443, 445, 1433, 3306, 3389, 5432, 5900, 5985, 6379, 9200, 11211, 27017).
- Detecta servicios reales mediante `nmap`.
- Muestra en consola: puerto, servicio, estado, métodos de ataque y defensa.
- Genera un informe en texto plano con todos los detalles.
- Requiere privilegios `root` para ejecutar escaneos SYN (`-sS`).

## Requisitos

- Python 3.6 o superior
- [python-nmap](https://pypi.org/project/python-nmap/)
- [Nmap](https://nmap.org/) instalado en el sistema

### Instalación de dependencias

```bash
pip install python-nmap