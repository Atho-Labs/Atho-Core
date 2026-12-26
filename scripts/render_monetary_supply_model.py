#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal, getcontext
from pathlib import Path

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.lib import colors

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "docs" / "monetary-supply-150-years.md"
OUTPUT = ROOT / "build" / "documents" / "ATHO_MONETARY_SUPPLY_MODEL_150_YEARS.pdf"
CONSTANTS_SOURCE = ROOT / "crates" / "atho-core" / "src" / "constants.rs"
getcontext().prec = 40


@dataclass(frozen=True)
class MonetaryModel:
    atoms_per_atho: int
    block_time_seconds: int
    blocks_per_day: int
    blocks_per_year: int
    base_reward_atho: Decimal
    halving_interval_blocks: int
    bootstrap_era_count: int
    tail_reward_atho: Decimal
    bootstrap_supply_atho: Decimal

    @property
    def bootstrap_blocks(self) -> int:
        return self.halving_interval_blocks * self.bootstrap_era_count

    @property
    def tail_start_height(self) -> int:
        return self.bootstrap_blocks + 1

    @property
    def annual_tail_issuance(self) -> Decimal:
        return Decimal(self.blocks_per_year) * self.tail_reward_atho

    @property
    def max_supply_atho(self) -> None:
        return None

    @property
    def final_subsidy_height(self) -> None:
        return None

    def reward_at_height(self, height: int) -> Decimal:
        if height <= 0:
            return Decimal(0)
        era = (height - 1) // self.halving_interval_blocks
        if era < self.bootstrap_era_count:
            return self.base_reward_atho / (Decimal(2) ** era)
        return self.tail_reward_atho

    def cumulative_supply(self, reward_blocks: int) -> Decimal:
        remaining = max(0, reward_blocks)
        issued = Decimal(0)
        for era in range(self.bootstrap_era_count):
            blocks = min(remaining, self.halving_interval_blocks)
            issued += Decimal(blocks) * self.base_reward_atho / (Decimal(2) ** era)
            remaining -= blocks
            if remaining <= 0:
                return issued
        return issued + Decimal(remaining) * self.tail_reward_atho

    def supply_at_year(self, year: int) -> Decimal:
        return self.cumulative_supply(year * self.blocks_per_year)

    def next_year_issuance(self, year: int) -> Decimal:
        return Decimal(self.blocks_per_year) * self.reward_at_height(year * self.blocks_per_year + 1)

    def annualized_rate(self, year: int) -> Decimal:
        supply = self.supply_at_year(year)
        return Decimal(0) if supply == 0 else self.next_year_issuance(year) * 100 / supply


def parse_rust_integer(source: str, name: str) -> int:
    match = re.search(rf"pub const {re.escape(name)}:\s*[^=]+\s*=\s*([0-9_]+);", source)
    if match is None:
        raise RuntimeError(f"could not read {name} from {CONSTANTS_SOURCE}")
    return int(match.group(1).replace("_", ""))


def load_model() -> MonetaryModel:
    source = CONSTANTS_SOURCE.read_text(encoding="utf-8")
    atoms = parse_rust_integer(source, "ATOMS_PER_ATHO")
    block_time = parse_rust_integer(source, "BLOCK_TIME_SECONDS")
    tail_divisor_match = re.search(r"TAIL_REWARD_ATOMS:\s*u64\s*=\s*ATOMS_PER_ATHO\s*/\s*([0-9_]+);", source)
    if tail_divisor_match is None:
        raise RuntimeError("tail reward expression changed")
    model = MonetaryModel(
        atoms_per_atho=atoms,
        block_time_seconds=block_time,
        blocks_per_day=86_400 // block_time,
        blocks_per_year=(86_400 // block_time) * 365,
        base_reward_atho=Decimal(parse_rust_integer(source, "BASE_SUBSIDY_ATHO")),
        halving_interval_blocks=parse_rust_integer(source, "HALVING_INTERVAL_BLOCKS"),
        bootstrap_era_count=parse_rust_integer(source, "BOOTSTRAP_ERA_COUNT"),
        tail_reward_atho=Decimal(1) / Decimal(int(tail_divisor_match.group(1).replace("_", ""))),
        bootstrap_supply_atho=Decimal(parse_rust_integer(source, "BOOTSTRAP_SUPPLY_ATHO")),
    )
    if model.cumulative_supply(model.bootstrap_blocks) != model.bootstrap_supply_atho:
        raise RuntimeError("bootstrap supply does not match consensus constants")
    return model


def render(output: Path = OUTPUT) -> Path:
    model = load_model()
    output.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    story = [Paragraph("Atho Monetary Supply Model: 150 Years", styles["Title"]), Spacer(1, 0.2 * inch)]
    for paragraph in SOURCE.read_text(encoding="utf-8").split("\n\n"):
        if paragraph.startswith("#") or paragraph.startswith("|") or paragraph.startswith("```"):
            continue
        story.extend([Paragraph(paragraph.replace("\n", " "), styles["BodyText"]), Spacer(1, 0.08 * inch)])
    data = [["Year", "Modeled supply (ATHO)"]] + [[str(year), f"{model.supply_at_year(year):,.0f}"] for year in (5, 10, 25, 50, 100, 150)]
    table = Table(data, colWidths=[1.2 * inch, 2.4 * inch])
    table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey)]))
    story.append(table)
    SimpleDocTemplate(str(output), pagesize=letter, title="Atho Monetary Supply Model: 150 Years").build(story)
    return output


if __name__ == "__main__":
    print(render())
