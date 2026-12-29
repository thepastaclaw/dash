#!/usr/bin/env python3
# Copyright (c) 2022-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Tests around pruning rev and blk files on startup."""

import platform
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error
from test_framework.wallet import MiniWallet


class FeatureRemovePrunedFilesOnStartupTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [["-fastprune", "-prune=1"]]
        if self.is_zstd_compiled():
            self.extra_args[0].append("-blockcompression=3")

    def mine_batches(self, blocks):
        n = blocks // 250
        for _ in range(n):
            self.generate(self.wallet, 250)
        self.generate(self.wallet, blocks % 250)

    def read_blocksdir_file(self, path):
        with open(self.nodes[0].blocks_path / "xor.dat", "rb") as xor_f:
            NUM_XOR_BYTES = 8 # From InitBlocksdirXorKey::xor_key.size()
            xor_dat = xor_f.read(NUM_XOR_BYTES)
        data = bytearray(path.read_bytes())
        for i in range(len(data)):
            data[i] ^= xor_dat[i % len(xor_dat)]
        return bytes(data)

    def has_compressed_undo_record(self, rev_file):
        data = self.read_blocksdir_file(rev_file)
        raw = rev_file.read_bytes()  # preallocated space is zero on disk, not XOR'd
        pos = 0
        while pos + 8 <= len(data) and raw[pos:pos + 4] != bytes(4):
            size_field = int.from_bytes(data[pos + 4:pos + 8], "little")
            if size_field & 0x80000000:
                return True
            # each undo record is followed by its 32-byte checksum
            pos += 8 + (size_field & 0x7fffffff) + 32
        return False

    def run_test(self):
        blk0 = self.nodes[0].blocks_path / "blk00000.dat"
        rev0 = self.nodes[0].blocks_path / "rev00000.dat"
        blk1 = self.nodes[0].blocks_path / "blk00001.dat"
        rev1 = self.nodes[0].blocks_path / "rev00001.dat"
        self.wallet = MiniWallet(self.nodes[0])
        self.mine_batches(1200)
        # a block spending many coins with the same script, so that its undo data compresses
        self.wallet.send_self_transfer_multi(from_node=self.nodes[0], utxos_to_spend=self.wallet.get_utxos()[:50], fee_per_output=10000)
        spend_block = self.generate(self.wallet, 1)[0]

        self.log.info("Open some files to check that this may delay deletion")
        fd1 = open(blk0, "rb")
        fd2 = open(rev1, "rb")
        self.nodes[0].pruneblockchain(1000)

        # Windows systems will not remove files with an open fd
        if platform.system() != 'Windows':
            assert not blk0.exists()
            assert not rev0.exists()
            assert not blk1.exists()
            assert not rev1.exists()
        else:
            assert blk0.exists()
            assert not rev0.exists()
            assert not blk1.exists()
            assert rev1.exists()

        self.log.info("Blocks left on disk are still readable")
        assert_equal(self.nodes[0].getblock(self.nodes[0].getblockhash(1100))["height"], 1100)
        if self.is_zstd_compiled():
            self.log.info("Blocks left on disk are stored zstd-compressed")
            newest_blk = sorted(self.nodes[0].blocks_path.glob("blk*.dat"))[-1]
            size_field = int.from_bytes(self.read_blocksdir_file(newest_blk)[4:8], "little")
            assert size_field & 0x80000000, f"{newest_blk.name} first record is not compressed"
            newest_rev = sorted(self.nodes[0].blocks_path.glob("rev*.dat"))[-1]
            assert self.has_compressed_undo_record(newest_rev), f"{newest_rev.name} holds no compressed undo record"
            self.log.info("Compressed undo data is still readable")
            assert_equal(self.nodes[0].getblockstats(spend_block)["ins"], 50)
        assert_raises_rpc_error(-1, "Block not available (pruned data)", self.nodes[0].getblock, self.nodes[0].getblockhash(100))

        self.log.info("Check that the files are removed on restart once the fds are closed")
        fd1.close()
        fd2.close()
        self.restart_node(0)
        assert not blk0.exists()
        assert not rev1.exists()

        self.log.info("Check that a reindex will wipe all files")

        def ls_files():
            ls = [
                entry.name
                for entry in self.nodes[0].blocks_path.iterdir()
                if entry.is_file() and any(map(entry.name.startswith, ["rev", "blk"]))
            ]
            return sorted(ls)

        # The exact number of files left depends on whether blocks are stored compressed
        assert_greater_than(len(ls_files()), 2)
        self.restart_node(0, extra_args=self.extra_args[0] + ["-reindex"])
        assert_equal(self.nodes[0].getblockcount(), 0)
        self.stop_node(0)  # Stop node to flush the two newly created files
        assert_equal(ls_files(), ["blk00000.dat", "rev00000.dat"])


if __name__ == '__main__':
    FeatureRemovePrunedFilesOnStartupTest().main()
