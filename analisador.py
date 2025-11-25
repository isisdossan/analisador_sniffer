#Bibliotecas para o sniffer
import socket
from scapy.all import sniff, IP
#Bibliotecas para comandos windows no python
import subprocess
#Biblioteca nativa do whois no python
import whois

# IP do servidor DHCP usado para obter o IP local
dhcp_server = input("Digite o endereço do servidor dhcp valido: ")

def get_ip_local():
    """Obtém o IP local da máquina de forma segura."""
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((dhcp_server, 80))
        return s.getsockname()[0]
    except Exception as e:
        print(f"Erro ao obter IP local: {e}")
        return None
    finally:
        if s:
            s.close()

ip_local = get_ip_local()
if not ip_local:
    print("IP local não pôde ser determinado. Encerrando.")
    exit()

# Função para processar cada pacote capturado
def mostrar_ip_destino(pkt):
    if IP in pkt and pkt[IP].dst != ip_local: #<-Evita processar pacotes destinados ao ip local
        ip = pkt[IP].dst
        # Executa nslookup
        try:
            resultado = subprocess.run(["nslookup", ip], capture_output=True, text=True, timeout=2)
            nome_host = None
            for linha in resultado.stdout.splitlines():
                if linha.strip().lower().startswith(("nome:", "name:")): #<-Pega só uma parte da saida do comando
                    nome_host = linha.split(":")[-1].strip()
                    break
            if not nome_host:
                print(f"Nome não encontrado para IP {ip}")
                return
        except subprocess.SubprocessError as e:
            print(f"Erro ao executar nslookup para {ip}: {e}")
            return

        # Só continua se nome_host foi encontrado
        partes = nome_host.split(".")
        if len(partes) < 2:
            print(f"Formato inesperado de nome: {nome_host}")
            return

        # Extrai o dominio do comando nslookup
        dominio = ".".join(partes[-2:])

        # Executa whois
        url = whois.whois(dominio)
        print(url.domain_name)

# Inicia o sniffer de pacotes
sniff(filter="(tcp port 80 or tcp port 443) and ip", prn=mostrar_ip_destino, store=0)