"""Run every experiment, retaining a clear failure marker for any failed run."""

from importlib import import_module
import json
import sys
from time import perf_counter
import traceback

from prototype.experiments.common import RESULTS


def main():
    timings = {}
    for letter in "abcdefghijkl":
        start = perf_counter()
        try:
            import_module(f"prototype.experiments.exp_{letter}").run()
        except Exception as error:
            traceback.print_exc()
            failure = {"status": "failed", "exception_type": type(error).__name__}
            (RESULTS / f"exp_{letter}.json").write_text(
                json.dumps(failure, indent=2) + "\n", encoding="utf-8",
            )
            timings[letter] = failure
        else:
            timings[letter] = {"status": "completed"}
        timings[letter]["seconds"] = round(perf_counter() - start, 3)
    missing = [letter.upper() for letter, row in timings.items() if row["status"] != "completed"]
    print("实验用时（秒）", {key.upper(): row["seconds"] for key, row in timings.items()})
    if missing:
        print("失败的实验", ", ".join(missing))
        return 1
    print("实验 A–L 全部完成。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
