"""Measure local library calls and canonical transaction validation."""

from collections import Counter
from importlib.metadata import version
from pathlib import Path
import json
import platform
import statistics
import subprocess
from time import perf_counter_ns

from prototype.chain import Node
from prototype.codec import DEFAULT_SUITE, encode
from prototype.consensus import Params, validate_tx
from prototype.primitives import ALGORITHMS, EC_ID, generate, sign, verify
from prototype.wallet import Wallet, announce, immediate

RESULTS = Path(__file__).resolve().parents[1] / "results"


def sample(action, count):
    measurements, results = [], []
    for _ in range(count):
        start = perf_counter_ns()
        result = action()
        measurements.append(perf_counter_ns() - start)
        results.append(result)
    return statistics.median(measurements) / 1_000_000, results


def algorithms():
    measurements = {}
    for name, alg in ALGORITHMS.items():
        sign_count = 5 if name.startswith("slh-dsa-") else 20
        keygen_ms, keys = sample(lambda: generate(name), 20)
        public, secret = keys[-1]
        message = b"QBTC signature benchmark"
        sign_ms, signatures = sample(lambda: sign(name, secret, message), sign_count)
        verify_ms, verdicts = sample(lambda: verify(name, public, message, signatures[-1]), 20)
        assert all(verdicts), name
        assert len(public) == alg.public_bytes and len(secret) == alg.secret_bytes
        if not name.startswith("lamport-"):
            assert not verify(name, public, message + b"!", signatures[-1]), name
        measurements[name] = {
            "family": alg.family, "public_bytes": len(public), "secret_bytes": len(secret),
            "signature_max_bytes": alg.signature_max_bytes,
            "signature_size_histogram": dict(sorted(Counter(map(len, signatures)).items())),
            "keygen_runs": 20, "sign_runs": sign_count, "verify_runs": 20,
            "keygen_ms_median": keygen_ms, "sign_ms_median": sign_ms, "verify_ms_median": verify_ms,
        }
        print(f"算法基准完成：{name}", flush=True)
    return measurements


def templates():
    wallet = Wallet()
    suite = DEFAULT_SUITE
    vault = wallet.ratchet_vault(suite)
    destination = wallet.single(suite)
    locks = {
        "single-ec": (destination, 0),
        "single-lattice": (wallet.single(suite, "ml-dsa-44"), 0),
        "hybrid-ec-lattice": (wallet.hybrid(suite, EC_ID, "ml-dsa-44"), 0),
        "hybrid-lattice-hash": (wallet.hybrid(suite, "ml-dsa-44", "slh-dsa-sha2-128s"), 0),
        "ratchet-vault-cold": (vault.lock, 1),
        "ratchet-vault-hot-announce": (vault.lock, 0),
    }
    node = Node(Params(difficulty=0), allocations=tuple(lock.output(100)
                                                       for lock, _ in locks.values()))
    targets = (destination.output(70), destination.output(29))
    results = {}

    def measure(name, tx, coin, point, height):
        verify_ms, effects = sample(lambda: validate_tx(node.state, node.params, height, tx), 30)
        assert all(effect.fee >= 0 for effect in effects)
        item = tx.inputs[0]
        tx_bytes = len(encode(tx))
        results[name] = {
            "input_count": len(tx.inputs), "output_count": len(tx.outputs),
            "tx_bytes": tx_bytes, "verify_runs": 30, "verify_ms_median": verify_ms,
            "verification_tps_serial": 1000 / verify_ms,
            "block_space_tps_4000000_bytes_600s": 4_000_000 // tx_bytes / 600,
            "utxo_entry_bytes": len(encode((point, coin))),
            "committed_output_bytes": len(encode(coin.output)),
            "revealed_branch_bytes": len(encode(item.branch)),
            "merkle_path_bytes": len(encode(item.path)),
            "merkle_sibling_digest_bytes": sum(len(sibling) for _, sibling in item.path),
            "witness_bytes": len(encode(item.witness)),
        }

    for point, (name, (lock, index)) in zip(node.genesis_outpoints, locks.items()):
        if name.endswith("-announce"):
            tx, pending = announce(node, point, lock, targets, wallet.secret)
        else:
            tx = immediate(node, point, lock, targets, wallet.secret, branch_index=index)
        measure(name, tx, node.state.utxos[point], point, 1)
        if name.endswith("-announce"):
            from prototype.consensus import Tx
            from prototype.wallet import first_output

            node.mine((tx,))
            pending_point = first_output(suite, tx)
            final_tx = Tx((pending.input(pending_point),), targets)
            measure("ratchet-vault-hot-finalize", final_tx, node.state.utxos[pending_point],
                    pending_point, pending.branches[0].mature_height)
    return results


def write_markdown(result):
    machine = result["machine"]
    lines = [
        "# QBTC 本机基准", "",
        f"CPU 为 {machine['cpu']}。Python {machine['python']}，"
        f"pqcrypto {machine['pqcrypto']}，cryptography {machine['cryptography']}。", "",
        "耗时为单进程串行调用的中位数。密钥生成包含库调用与序列化。"
        "签名和验签使用同一条短消息，Lamport 重复签同一消息仅用于原语计时。", "",
        "| 算法 | 公钥 B | 私钥 B | 实测签名 B | 生成 ms（次数） | 签名 ms（次数） | 验签 ms（次数） |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for name, row in result["algorithms"].items():
        sizes = "/".join(map(str, row["signature_size_histogram"]))
        times = [f"{row[key + '_ms_median']:.4f}（{row[key + '_runs']}）"
                 for key in ("keygen", "sign", "verify")]
        lines.append(f"| {name} | {row['public_bytes']} | {row['secret_bytes']} | "
                     f"{sizes} | {' | '.join(times)} |")
    lines.extend([
        "", "交易验证含分支证明、签名、余额、费率相关字节编码和共识检查。"
        "区块空间 TPS 用 4,000,000 B、600 s 和单笔交易实测字节数计算，"
        "忽略区块头和 coinbase。验证 TPS 取交易验证中位时间的倒数。"
        "UTXO 字节含 outpoint、锁套件和适用时的 announce 元数据。"
        "Merkle 路径列含编码开销，分支列为完整揭示。", "",
        "| 模板与路径 | 输入→输出 | 交易 B | 验证 ms | 单核验证 TPS | 区块空间 TPS | UTXO 项 B | 分支 B | Merkle 路径 B |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for name, row in result["templates"].items():
        lines.append(
            f"| {name} | {row['input_count']}→{row['output_count']} | {row['tx_bytes']} | "
            f"{row['verify_ms_median']:.4f} | {row['verification_tps_serial']:.1f} | "
            f"{row['block_space_tps_4000000_bytes_600s']:.3f} | {row['utxo_entry_bytes']} | "
            f"{row['revealed_branch_bytes']} | {row['merkle_path_bytes']} |"
        )
    lines.extend([
        "", "热分支按共识使用一笔 announce 和一笔 finalize。两行应合并计算完整热支出空间，"
        "并额外等待成熟高度。数字描述本机验证调用和编码空间，实网吞吐还取决于网络、存储、"
        "区块构建、竞争交易和矿工策略。", "",
    ])
    (RESULTS / "BENCHMARKS.md").write_text("\n".join(lines), encoding="utf-8")


def main():
    cpu = subprocess.check_output(
        ["powershell", "-NoProfile", "-Command",
         "Get-CimInstance Win32_Processor | Select-Object -ExpandProperty Name"],
        text=True, timeout=20,
    ).strip()
    result = {
        "machine": {"cpu": cpu, "python": platform.python_version(),
                    **{name: version(name) for name in ("pqcrypto", "cryptography", "pytest")}},
        "algorithms": algorithms(),
        "templates": templates(),
    }
    (RESULTS / "benchmarks.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
    )
    write_markdown(result)
    print("算法和交易验证基准已完成。")


if __name__ == "__main__":
    main()
