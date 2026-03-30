import argparse
import socket
import concurrent.futures 

# Aim the target and ports and Initialize the Parser
parser = argparse.ArgumentParser(description="Cebo's Native TCP Scanner")

# parse flags
parser.add_argument("-t", "--target", help="The target IP address to scan", required=True)
parser.add_argument("-q", "--quiet", action="store_true", help="Run in silent mode")
parser.add_argument("-w", "--workers", type=int, default=100, help="Number of threads")
# type=int tells Python to treat the input as a math number, not a text string

# Command Python to read the terminal and lock in the variables
args = parser.parse_args()

ports_to_scan = range(1, 65000)

# Assing the captured IP address to  'target' variable and workers
target = args.target

threads = args.workers

# Step 1: Create the socket (IPv4, TCP)
def scan_port(port):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        # Step 2: Do not wait forever
        s.settimeout(1)

        # Step 3: Attempt the TCP Handshake
        result = s.connect_ex((target, port))
        
        # Step 4: Check if it works
        if result == 0:
                print(f"[!] BOOM: Port {port} is OPEN on {target}")
			
		# Interrogation (Banner Grabb
                try:
                    banner = s.recv(1024).decode('utf-8').strip()
			
                    if banner:
                        print(f" -> Banner: {banner}")
                except:
                    print(" ->  No banner received")
        # Step 5: CLean up your tracks
        s.close()

if not args.quiet:
	print("[*] Deploying threads...")

# 100 threads
with concurrent.futures.ThreadPoolExecutor(threads) as executor: 
	
	executor.map(scan_port, ports_to_scan)

print("[*] Scan complete!")
