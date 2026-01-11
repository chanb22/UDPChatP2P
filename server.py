# CSC3002F Network Assignment 1 2024
# Server
# BLLCHA013, TSHREN020, MTHMPI009

from socket import socket, AF_INET, SOCK_STREAM
from threading import Thread
import json
import time
import sys
import getopt

# List of peers registered with server
peers = []

# Serialize, encode, and send a message over TCP
def send_message(conn, message):
    message = json.dumps(message).encode()
    conn.sendall(message)

# Receive, deserialize, and decode a message over TCP
def recv_message(conn):
    message = conn.recv(1024)
    message = json.loads(message.decode())
    return message

# Strip internal server information (such as ttl) from the dictionary representing a peer
def peer_strip_internal(peer):
    new_peer = peer.copy()
    new_peer.pop("ttl")
    return new_peer

# Server registration handler, register peer with server
def register(ip, port, username, privacy):
    # Check if port, username, and privacy are valid
    if (1 <= port <= 65535) and (username.isalnum()) and (privacy in ("public", "private")):
        # Check if username, or IP/port are already registered (prevent duplicates)
        for peer in peers:
            if peer.get("username") == username:
                message = { "type": "control", "status": "failed", "reason": "username" }
                print("Peer Handler: registration failed because username already taken")
                return message
            if (peer.get("port") == port) and (peer.get("ip") == ip):
                message = { "type": "control", "status": "failed", "reason": "ip_port" }
                print("Peer Handler: registration failed because IP and port already taken")
                return message
        # Add peer to peer list (registration checks succeeded)
        peers.append({ "username": username, "ip": ip, "port": port, "privacy": privacy, "status": "online", "ttl": 10 })
        message = { "type": "control", "status": "success" }
        print("Peer Handler: registration successful")
    else:
        message = { "type": "control", "status": "failed", "reason": "invalid" }
    return message

# Keepalive handler, keep peer registered/online
def keepalive(ip):
    # Check for peer IP address in peer list
    for peer in peers:
        if peer.get("ip") == ip:
            # Reset ttl to 10
            peer["ttl"] = 10
            # Reset status to online in case it was set to offline by reaper
            peer["status"] = "online"
            print("Peer Handler: keepalive success")
            return

    print("Peer Handler: keepalive failed")

# Get a stripped (remove internal information) list of registered peers
def get_peer_list():
    peerlist = [] # New temporary peer list (so we don't modify the real one)
    # Copy stripped peers into new peer list
    for peer in peers:
        peerinfo = peer_strip_internal(peer)
        peerlist.append(peerinfo)
    # Construct message of stripped peers
    message = { "type": "data", "content": peerlist }
    print("Peer Handler: get peer list successful")
    return message

# Reaper - removes dead peers (peers that are inactive/no keepalive for a while)
def reaper():
    while True:
        # Scan through peer list
        for peer in peers:
            ttl = peer.get("ttl")
            if ttl <= 0: # Peer is dead and will be reaped (removed/deregistered)
                peers.remove(peer)
                print("Reaper: removed dead peer")
                break
            elif ttl == 7: # Peer will be marked as offline (no keepalive received for a while)
                peer["status"] = "offline"
                print("Reaper: peer went offline")
            # ttl of all peers is decremented by 1 each time reaper checks
            peer["ttl"] -= 1
        time.sleep(10) # Wait a bit before running again

# Peer handler thread function for each active/registered peer
def handle_peer(conn, addrinfo):
    while True:
        # Try receive message
        try:
            message = recv_message(conn)
            action = message.get("action")
        # If invalid data received, kill this thread by returning (stop handling this peer)
        # Prevents "zombie" threads building up by dropping invalid connections
        except:
            print("Killing peer connection")
            return

        # Check what action peer wants to perform and execute accordingly
        if action == "register": # Peer wants to register
            ip = str(addrinfo[0])
            port = message.get("port")
            username = message.get("username")
            privacy = message.get("privacy")

            message = register(ip, port, username, privacy)
            send_message(conn, message)
        elif action == "keepalive": # Peer sent a keepalive
            ip = str(addrinfo[0])
            keepalive(ip)
        elif action == "getpeerlist": # Peer wants a list of registered peers
            message = get_peer_list()
            send_message(conn, message)
        else: # Peer made an invalid request
            message = { "type": "control", "status": "failed", "reason": "invalid" }
            send_message(conn, message)
            print("Peer Handler: invalid request")

# Main function
def main():
    # Get command line arguments and process accordingly
    arglist = sys.argv[1:] # Ignore first argument (filename of program)
    try:
        args, values = getopt.getopt(arglist, "", ["port="])
        if len(args) == 0: # If no arguments provided
            print("Invalid arguments. Provide argument --port <port>")
            return
        for arg, value in args:
            if arg == "--port": # Check for port argument
                port = value
            else: # Invalid argument found
                print("Invalid arguments. Provide argument --port <port>")
                return
    except: # Invalid arguments
        print("Invalid arguments. Provide argument --port <port>")
        return
    
    # Check if port is valid digits and between valid numbers
    if not port.isdigit():
        print("Invalid port. Must be digits.")
        return
    else:
        port = int(port)
        if not (1 <= port <= 65535):
            print("Invalid port. Must be between 1 and 65535.")
            return

    # Start reaper thread to automatically prune/remove dead peers
    grim_reaper = Thread(target=reaper)
    grim_reaper.daemon = True
    grim_reaper.start()

    sock = socket(AF_INET, SOCK_STREAM) # Create IPv4 TCP socket
    sock.bind(('', port)) # Bind socket on all IPs, on specific port
    sock.listen() # Listen for incoming connections
    print("Server listening on TCP port " + str(port))

    # Accept incoming connections and dispatch a new peer handler thread to handle that connection
    while True:
        conn, addrinfo = sock.accept()
        print("Accepted new connection from " + str(addrinfo[0]) + ":" + str(addrinfo[1]))

        peer_handler = Thread(target=handle_peer, args=(conn, addrinfo))
        peer_handler.daemon = True
        peer_handler.start()

if __name__ == "__main__":
    main()
