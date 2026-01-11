# CSC3002F Network Assignment 1 2024
# Client
# BLLCHA013 (Channing Bellamy)

from socket import socket, AF_INET, SOCK_DGRAM, SOCK_STREAM
from threading import Thread
import json
import hashlib
import time
import os
import ipaddress

# Generate a checksum for text using SHA256
def gen_checksum(input):
    checksum = hashlib.sha256(input.encode()).hexdigest()
    return checksum

# Generate a checksum for a file using SHA256
def gen_file_checksum(filepath):
    summer = hashlib.sha256() # Create checksummer
    with open(filepath, 'rb') as file: # Open a file from filepath
        while True: # Read in entire file in 64 KB chunks
            data = file.read(65536) # Read 64 KB
            if not data: # Check if EOF
                break
            summer.update(data) # Update the checksummer with the new data
    checksum = summer.hexdigest() # Get the checksum of the file
    return checksum

# Generate an SHA256 hash with salt for a password/pre-shared key
def hash_password(input):
    salt = "QmUjSnGhK" # Salt (used by all clients)
    # Use PBKDF2_HMAC SHA256 with 600000 iterations to hash password.
    # Parameters chosen from OWASP 2023 recommendations
    hashed_password = hashlib.pbkdf2_hmac('sha256', input.encode(), salt.encode(), 600000).hex()
    return hashed_password

# Serialize, encode, and send a message over TCP
def send_message_tcp(sock_tcp, message):
    message = json.dumps(message).encode()
    sock_tcp.sendall(message)

# Serialize, encode, and send a message over UDP
def send_message_udp(sock_udp, ip, port, message):
    message = json.dumps(message).encode()
    sock_udp.sendto(message, (ip, port))

# Receive, deserialize, and "s:n:gp:c:m:k:r",decode a message over TCP
def recv_message_tcp(sock_tcp):
    message = sock_tcp.recv(1024)
    message = json.loads(message.decode())
    return message

# Receive, deserialize, and decode a message over UDP
def recv_message_udp(sock_udp):
    message = sock_udp.recv(1024)
    message = json.loads(message.decode())
    return message

# Keepalive, send keepalive to server periodically to stay online/registered
def keepalive(sock_tcp):
    message = { "type": "command", "action": "keepalive" }
    while True:
        time.sleep(5) # Wait a bit before sending next keepalive
        send_message_tcp(sock_tcp, message)

# Register ourselves with server
def register(sock_tcp, port, username, privacy):
    # Build registration message
    message = {
        "type": "command",
        "action": "register",
        "port": port,
        "username": username,
        "privacy": privacy
    }
    send_message_tcp(sock_tcp, message) # Send registration request
    message = recv_message_tcp(sock_tcp) # Get server response
    # Check server response (if successful or not)
    if message.get("status") == "success":
        print("Registered successfully")
        return True
    else:
        if message.get("reason") == "username": # Username already taken on server
            print("Username already taken")
        else:
            print("Registration failed: " + message.get("reason"))
        return False

# Get a list of peers from the server
def get_peer_list(sock_tcp):
    message = {
        "type": "command",
        "action": "getpeerlist"
    }
    send_message_tcp(sock_tcp, message) # Send request
    message = recv_message_tcp(sock_tcp) # Get server response
    peers = message.get("content") # Get list of peers from server

    # Build a nice string of peers to easily print to console
    if len(peers) == 0:
        peerstr = "<no peers>\n"
        return peerstr
    peerstr = ""
    for peer in peers:
        # Get peer information from message
        pusername = peer.get("username")
        pip = peer.get("ip")
        pport = str(peer.get("port"))
        pprivacy = peer.get("privacy")
        pstatus = peer.get("status")
        # Build string
        peerstr += pusername + " - " + pip + ":" + pport + " (" + pprivacy + ", " + pstatus + ")\n"
    return peerstr

# Receive handler - wait for messages from peer
def recv_messages(sock_udp):
    while True:
        # Wait for message from peer
        message = recv_message_udp(sock_udp)

        # Get type (if control or data) and act accordingly
        message_type = message.get("type")

        if message_type == "control": # This is a control message
            status = message.get("status")
            if status == "success": # If successful, overwrite with checkmark
                print("\r✓ You > ", end = "")
                continue
            else:
                # If failed, print reason so user knows what went wrong
                reason = message.get("reason")
                if reason == "pskhash":
                    print("\rERROR: pre-shared key hash mismatch", end = "")
                elif reason == "checksum":
                    print("\rERROR: checksum mismatch", end = "")
                elif reason == "checksum":
                    print("\rERROR: timeout", end = "")
                else:
                    print("\rERROR: peer says " + reason, end = "")

        elif message_type == "data": # This is a data message
            datatype = message.get("datatype")
            message_pskhash = message.get("pskhash")
            message_checksum = message.get("checksum")

            if datatype == "text": # This is a text chat message
                message_content = message.get("content")

                # Check message authenticity and integrity
                if message_pskhash != pskhash: # Check if pre-shared key hashes match
                    print("\rERROR: pre-shared key hash mismatch", end = "")
                    message = { "type": "control", "status": "failed", "reason": "pskhash" }
                elif message_checksum != gen_checksum(message_content): # Check checksum to ensure message is intact
                    print("\rERROR: checksum mismatch", end = "")
                    message = { "type": "control", "status": "failed", "reason": "checksum" }
                else: # Message is okay, print it
                    print("\rPeer > " + message_content, end = "")
                    message = { "type": "control", "status": "success" }

                send_message_udp(sock_udp, ip, port, message) # Respond back to peer with status of message delivery

            elif datatype == "file": # This is a file
                print("Receiving file...")
                filename = str(time.time()) + "-" + message.get("filename") # Prepend timestamp to avoid overwriting another file

                with open(os.path.join(os.getcwd(), filename), 'wb') as file: # Open a file for writing
                    size_received = 0 # We haven't received anything yet, keep track of received bytes
                    totalsize = message.get("totalsize")

                    sock_udp.settimeout(2) # Set timeout for file receiving
                    while size_received < totalsize: # Receive data until entire size is received
                        try:
                            data = sock_udp.recv(1024)
                        except TimeoutError:
                            print("File receive timed out.")
                            sock_udp.settimeout(None) # Reset timeout back to normal
                            message = { "type": "control", "status": "failed", "reason": "timeout" }
                            send_message_udp(sock_udp, ip, port, message)
                            break

                        size_received += len(data)
                        file.write(data) # Write out data to file
                    sock_udp.settimeout(None) # Reset timeout back to normal

                # Check message authenticity and integrity
                if message_checksum != gen_file_checksum(filename): # Check received file checksum
                    print("\rERROR: checksum mismatch", end = "")
                    message = { "type": "control", "status": "failed", "reason": "checksum" }
                elif message_pskhash != pskhash: # Check if pre-shared key hashes match
                    print("\rERROR: pre-shared key hash mismatch", end = "")
                    message = { "type": "control", "status": "failed", "reason": "pskhash" }
                else: # File is intact
                    print("\rFile received intact: " + filename, end = "")
                    message = { "type": "control", "status": "success" }

                send_message_udp(sock_udp, ip, port, message) # Respond back to peer with status of file delivery

            else: # Invalid message datatype received
                print("\rERROR: Invalid datatype received", end = "")

        else: # Invalid message type received
            print("\rERROR: Invalid message type received", end = "")

        # Reset input prompt
        print("\n  You > ", end = "")

# Send message handler - handle console input and send messages to peer
def send_message(sock_udp, sock_tcp):
    print("Type '.leave' to leave this chat and return to the menu, or '.sendfile' to send a file.")

    while True:
        text = input("  You > ") # Get console input

        if text == ".sendfile": # Send a file
            filepath = input("Enter file path: ") # Get path of file from user
            try:
                checksum = gen_file_checksum(filepath) # Generate checksum of file
            except:
                print("File not found, path incorrect, or file cannot be read.")
                continue

            with open(filepath, 'rb') as file: # Open file for reading
                filename = os.path.basename(filepath) # Get name of file
                totalsize = os.path.getsize(filepath) # Get size of file

                # Construct message content
                message = {
                    "type": "data",
                    "datatype": "file",
                    "checksum": checksum,
                    "pskhash": pskhash,
                    "totalsize": totalsize,
                    "filename": filename,
                }

                send_message_udp(sock_udp, ip, port, message) # Send message to peer (notify of coming file transfer)

                print("Sending file... ", end = "")
                while True: # Send file to peer in chunks
                    time.sleep(0.001) # Slow down UDP transfer to avoid corruption
                    data = file.read(1024) # Read 1024 bytes from file
                    if not data: # Check if EOF
                        break
                    sock_udp.sendto(data, (ip, port)) # Send the file chunk to peer

        elif text == ".leave": # Leave the chat
            return

        else: # Send a text chat message to peer
            message = {
                "type": "data",
                "datatype": "text",
                "checksum": gen_checksum(text),
                "pskhash": pskhash,
                "content": text
            }
            send_message_udp(sock_udp, ip, port, message) # Send message to peer

# Main function
def main():
    # Create UDP and TCP sockets
    sock_udp = socket(AF_INET, SOCK_DGRAM)
    sock_tcp = socket(AF_INET, SOCK_STREAM)

    # Boolean flags and global variables to keep track of client state
    registered = False
    server_provided = False
    username_provided = False
    port_provided = False
    port_bound = False
    recv_thread_started = False
    global ip
    global port
    global pskhash

    # Get server details (optional)
    # If the user doesn't enter these details, server-related functionality will be unavailable
    server_ip = input("Enter server IP address (leave blank for none): ")

    if not (server_ip == ""): # Check if server provided
        try:
            ipaddress.ip_address(server_ip)
        except:
            print("Invalid server IP address.")
            return

        server_port = input("Enter server port: ")

        if server_port.isdigit(): # Check if server port is digits only
            server_port = int(server_port)

            if (1 <= server_port <= 65535): # Check range of port
                sock_tcp.connect((server_ip, server_port)) # Open TCP connection to server
                server_provided = True # We are connected to a server

            else:
                print("Invalid server port. Must be between 1 and 65535.")
                return
        else:
            print("Invalid server port.")
            return

    # Menu system
    while True:
        print("Type '.list' for a peer list, '.register' to register with a server, '.chat' to chat to a peer, or '.quit' to exit the program.")

        command = input("Menu > ")

        # Check if input is a valid command and act accordingly
        if (command == ".list"): # Get peer list from server
            if server_provided:
                print("Peer List:")
                print(get_peer_list(sock_tcp))

            else:
                print("Can't get peer list - no server provided.")

        elif command == ".register": # Register with server
            if server_provided:
                if not registered:
                    if not port_provided:
                        while True:
                            port = input("Enter your port: ")
                            # Port validation
                            if port.isdigit():
                                port = int(port)
                                if (1 <= port <= 65536):
                                    port_provided = True
                                    break
                                else:
                                    print("Invalid port. Must be between 1 and 65535.")
                            else:
                                print("Invalid port.")

                    if not username_provided:
                        while True:
                            username = input("Enter your username: ")
                            # Username validation
                            if username.isalnum():
                                username_provided = True
                                break
                            else:
                                print("Invalid username. Username must be alphanumeric.")
                    
                    while True:
                        privacy = input("Privacy: public or private: ")
                        # Privacy option validation
                        if privacy in ("public", "private"):
                            break
                        else:
                            print("Invalid privacy label. Must be one of: 'public', 'private'.")

                    # Act accordingly based on registration result
                    if register(sock_tcp, port, username, privacy):
                        registered = True
                        # Start the keepalive thread to stay online/registered with server
                        keepalive_thread = Thread(target=keepalive, args=(sock_tcp,))
                        keepalive_thread.daemon = True
                        keepalive_thread.start()

                    else:
                        print("Couldn't register.")
                        username_provided = False
                else:
                    print("Already registered.")
            else:
                print("Can't register - no server provided.")

        elif command == ".chat": # Chat with another peer
            if not port_provided:
                while True:
                    port = input("Enter your port: ")
                    # Port validation
                    if port.isdigit():
                        port = int(port)
                        if (1 <= port <= 65536):
                            port_provided = True
                            break
                        else:
                            print("Invalid port. Must be between 1 and 65535.")
                    else:
                        print("Invalid port.")

            if not port_bound: # Only bind if not previously bound
                sock_udp.bind(('', port)) # Bind on all IPs on specified port on UDP
                port_bound = True

            # Generate pskhash if psk used, otherwise pskhash becomes empty string
            psk = input("Enter pre-shared key (leave blank for none): ")
            if psk == "":
                pskhash = ""
            else:
                pskhash = hash_password(psk)

            while True:
                ip = input("Enter peer IP address: ")
                # IP address validation
                try:
                    ipaddress.ip_address(ip) # Try get ip_address, if exception occurs, then user didn't enter a valid IP address
                    break
                except:
                    print("Invalid peer IP address.")

            while True:
                port = input("Enter peer port: ")
                # Port validation
                if port.isdigit():
                    port = int(port)
                    if (1 <= port <= 65536):
                        break
                    else:
                        print("Invalid peer port. Must be between 1 and 65535.")
                else:
                    print("Invalid peer port.")

            if not recv_thread_started:
                # Start receive thread to handle/receive incoming peer messages
                receive_thread = Thread(target=recv_messages, args=(sock_udp,))
                receive_thread.daemon = True
                receive_thread.start()
                recv_thread_started = True

            # Start send function to handle sending messages to peer
            send_message(sock_udp, sock_tcp)

        elif command == ".quit": # Quit client
            return

        else:
            print("Invalid option.")

if __name__ == "__main__":
    main()
