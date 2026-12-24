
import csv
import math
from pathlib import Path
from collections import defaultdict

CSV_FILE = Path("results/performance_2000_urls_detailed.csv")


def calculate_averages():
    if not CSV_FILE.exists():
        print(f"ERROR: CSV file not found: {CSV_FILE}")
        return

    values = defaultdict(list)

    with CSV_FILE.open("r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames:
            print("ERROR: CSV file is empty or has no header.")
            return

        total_rows = 0

        for row in reader:
            total_rows += 1

            for column, value in row.items():
                if value is None or not value.strip():
                    continue

                try:
                    number = float(value)

                    if math.isfinite(number):
                        values[column].append(number)

                except (ValueError, TypeError):
                    continue

    print("\n" + "=" * 90)
    print("              BENCHMARK PERFORMANCE - AVERAGE RESULTS")
    print("=" * 90)

    print(f"CSV file       : {CSV_FILE}")
    print(f"Total records  : {total_rows}")
    print("-" * 90)

    print(f"{'COLUMN':42s} {'COUNT':>10s} {'AVERAGE':>18s}")
    print("-" * 90)

    for column, numbers in values.items():
        average = sum(numbers) / len(numbers)

        print(
            f"{column:42s} "
            f"{len(numbers):10d} "
            f"{average:18.3f}"
        )

    print("=" * 90)
    print("Calculation completed.\n")


if __name__ == "__main__":
    calculate_averages()
