import os
import json
import hashlib
from datetime import datetime

from scapy.all import rdpcap


class Block:
    def __init__(
        self,
        index,
        timestamp,
        evidence_file,
        packet_count,
        file_size,
        evidence_hash,
        previous_hash
    ):
        self.index = index
        self.timestamp = timestamp
        self.evidence_file = evidence_file
        self.packet_count = packet_count
        self.file_size = file_size
        self.evidence_hash = evidence_hash
        self.previous_hash = previous_hash
        self.block_hash = self.calculate_hash()

    def calculate_hash(self):
        data = json.dumps({
            "index": self.index,
            "timestamp": self.timestamp,
            "evidence_file": self.evidence_file,
            "packet_count": self.packet_count,
            "file_size": self.file_size,
            "evidence_hash": self.evidence_hash,
            "previous_hash": self.previous_hash
        }, sort_keys=True)

        return hashlib.sha256(data.encode()).hexdigest()


class Blockchain:
    def __init__(self):
        self.chain = [self.create_genesis_block()]

    def create_genesis_block(self):
        return Block(
            index=0,
            timestamp=str(datetime.now()),
            evidence_file="Genesis Block",
            packet_count=0,
            file_size=0,
            evidence_hash="0",
            previous_hash="0"
        )

    def get_latest_block(self):
        return self.chain[-1]

    def add_block(
        self,
        evidence_file,
        packet_count,
        file_size,
        evidence_hash
    ):
        previous_block = self.get_latest_block()

        new_block = Block(
            index=len(self.chain),
            timestamp=str(datetime.now()),
            evidence_file=evidence_file,
            packet_count=packet_count,
            file_size=file_size,
            evidence_hash=evidence_hash,
            previous_hash=previous_block.block_hash
        )

        self.chain.append(new_block)

    def validate_chain(self):
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]

            if current.block_hash != current.calculate_hash():
                return False

            if current.previous_hash != previous.block_hash:
                return False

        return True


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as f:
        while chunk := f.read(4096):
            sha256.update(chunk)

    return sha256.hexdigest()


def get_packet_count(file_path):
    packets = rdpcap(file_path)
    return len(packets)


def main():
    evidence_folder = "../evidence"

    blockchain = Blockchain()

    files = sorted([
        f for f in os.listdir(evidence_folder)
        if f.endswith(".pcap")
    ])

    print("=" * 80)
    print("HASHING RESULT")
    print("=" * 80)

    for file_name in files:
        file_path = os.path.join(evidence_folder, file_name)

        packet_count = get_packet_count(file_path)
        file_size = os.path.getsize(file_path)
        evidence_hash = calculate_sha256(file_path)

        print(f"\nFile          : {file_name}")
        print(f"Packet Count  : {packet_count}")
        print(f"File Size     : {file_size} bytes")
        print(f"SHA-256       : {evidence_hash}")

        blockchain.add_block(
            evidence_file=file_name,
            packet_count=packet_count,
            file_size=file_size,
            evidence_hash=evidence_hash
        )

    print("\n" + "=" * 80)
    print("BLOCKCHAIN RESULT")
    print("=" * 80)

    for block in blockchain.chain:
        print(f"\nIndex          : {block.index}")
        print(f"Timestamp      : {block.timestamp}")
        print(f"Evidence File  : {block.evidence_file}")
        print(f"Packet Count   : {block.packet_count}")
        print(f"File Size      : {block.file_size} bytes")
        print(f"Evidence Hash  : {block.evidence_hash}")
        print(f"Previous Hash  : {block.previous_hash}")
        print(f"Block Hash     : {block.block_hash}")

    print("\n" + "=" * 80)

    if blockchain.validate_chain():
        print("Blockchain Validation : VALID")
    else:
        print("Blockchain Validation : INVALID")


if __name__ == "__main__":
    main()