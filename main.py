import json
import nmap
import re
import os
import sys
from datetime import datetime

def validar_ip(ip):
    patron = r"^(\d{1,3}\.){3}\d{1,3}$"
    if not re.match(patron, ip):
        return False
    return all(0 <= int(parte) <= 255 for parte in ip.split("."))

def generar_informe(ip, puertos_abiertos, infopuertos):
    """
    Genera un archivo de informe con los resultados del escaneo.
    
    :param ip: IP escaneada
    :param puertos_abiertos: dict con información de puertos abiertos (nm[ip]['tcp'])
    :param infopuertos: dict cargado desde puertoslista.json
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    nombre_informe = f"informe_escaneo_{ip}_{timestamp}.txt"
    
    with open(nombre_informe, 'w', encoding='utf-8') as f:
        f.write(f"{'='*60}\n")
        f.write(f"INFORME DE ESCANEO DE PUERTOS\n")
        f.write(f"{'='*60}\n")
        f.write(f"IP objetivo: {ip}\n")
        f.write(f"Fecha y hora: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Puertos escaneados: 21,22,23,25,53,80,135,139,389,443,445,1433,3306,3389,5432,5900,5985,6379,9200,11211,27017\n")
        f.write(f"Total puertos abiertos: {len(puertos_abiertos)}\n")
        f.write(f"{'='*60}\n\n")
        
        if not puertos_abiertos:
            f.write("No se encontraron puertos TCP abiertos.\n")
            return
        
        for puerto, datos in puertos_abiertos.items():
            puerto_str = str(puerto)
            estado = datos['state']
            servicio_detectado = datos['name']
            f.write(f"[!] PUERTO {puerto_str} - Estado: {estado.upper()}\n")
            f.write(f"    Servicio detectado por nmap: {servicio_detectado}\n")
            
            if puerto_str in infopuertos:
                info = infopuertos[puerto_str]
                f.write(f"    Servicio conocido: {info['servicio']}\n")
                f.write(f"    Método de ataque:\n")
                for linea in info['metodo_ataque'].split('\n'):
                    f.write(f"        {linea}\n")
                f.write(f"    Método de defensa:\n")
                for linea in info['metodo_defensa'].split('\n'):
                    f.write(f"        {linea}\n")
            else:
                f.write(f"    Sin detalles en base de datos.\n")
            f.write("\n")
        
        f.write(f"{'='*60}\n")
        f.write("FIN DEL INFORME\n")
        f.write(f"{'='*60}\n")
    
    print(f"[*] Informe guardado en: {nombre_informe}")

# Verificar que se ejecuta como root (necesario para -sS)
if os.geteuid() != 0:
    print("[!] Este script requiere privilegios root. Ejecutar con sudo.")
    sys.exit(1)

puertos_objetivo = "21,22,23,25,53,80,135,139,389,443,445,1433,3306,3389,5432,5900,5985,6379,9200,11211,27017"

nm = nmap.PortScanner()

ipatacada = input("Ingrese la IP que desea escanear: ").strip()

if not validar_ip(ipatacada):
    print("[!] IP inválida.")
    sys.exit(1)

print(f"[*] Escaneando {ipatacada}...")
nm.scan(ipatacada, puertos_objetivo, arguments='-sS -T2')

# Verificar que el host respondió
if ipatacada not in nm.all_hosts():
    print("[!] El host no respondió o está caído.")
    sys.exit(1)

if 'tcp' not in nm[ipatacada]:
    print("[-] No se encontraron puertos TCP abiertos.")
    sys.exit(0)

# Cargar base de datos de información de puertos
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(BASE_DIR, 'puertoslista.json'), 'r', encoding='utf-8') as f:
    infopuertos = json.load(f)

# Recopilar datos de puertos abiertos para el informe
puertos_abiertos = {}

for p in nm[ipatacada]['tcp'].keys():
    estado = nm[ipatacada]['tcp'][p]['state']
    servicio_detectado = nm[ipatacada]['tcp'][p]['name']
    puerto_str = str(p)
    resultado = infopuertos.get(puerto_str)
    
    # Guardar para el informe
    puertos_abiertos[p] = {
        'state': estado,
        'name': servicio_detectado
    }
    
    if resultado:
        print(f"\n[!] ALERTA: Puerto {puerto_str} ({resultado['servicio']}) - Estado: {estado.upper()}")
        print(f"    Servicio detectado por nmap: {servicio_detectado}")
        print(f"    - Método de ataque: {resultado['metodo_ataque']}")
        print(f"    - Método de defensa: {resultado['metodo_defensa']}")
    else:
        print(f"\n[-] Puerto {puerto_str} - Estado: {estado.upper()} - Sin detalles en base de datos.")

# Generar informe después de mostrar resultados
generar_informe(ipatacada, puertos_abiertos, infopuertos)