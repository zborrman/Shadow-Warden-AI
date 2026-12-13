"""A short product-category list for the autocomplete (Task 19B).

Written for this project. It is not Google's or Shopify's taxonomy and is never
fetched; a seller may type any path of their own instead.
"""
from __future__ import annotations

_TREE: dict[str, dict[str, tuple[str, ...]]] = {
    "Apparel": {"Clothing": ("Tops", "Bottoms", "Outerwear", "Sleepwear"),
                "Shoes": ("Sneakers", "Boots", "Sandals"),
                "Accessories": ("Bags", "Belts", "Hats", "Jewellery", "Watches")},
    "Automotive": {"Care": ("Cleaning", "Waxes and Polish"), "Parts": ("Filters", "Lighting", "Wipers"),
                   "Accessories": ("Interior", "Exterior")},
    "Baby": {"Feeding": ("Bottles", "Bibs"), "Nursery": ("Bedding", "Decor"), "Travel": ("Strollers", "Carriers")},
    "Beauty": {"Skin Care": ("Cleansers", "Moisturisers", "Sun Care"), "Hair Care": ("Shampoo", "Styling"),
               "Fragrance": ("Perfume", "Home Fragrance")},
    "Books and Media": {"Books": ("Fiction", "Non-fiction", "Children"), "Music": ("Vinyl", "Instruments")},
    "Electronics": {"Audio": ("Headphones", "Speakers"), "Computers": ("Components", "Peripherals", "Cables"),
                    "Phones": ("Cases", "Chargers"), "Cameras": ("Lenses", "Tripods")},
    "Food and Drink": {"Pantry": ("Spices", "Sauces", "Snacks"), "Drinks": ("Coffee", "Tea")},
    "Hardware": {"Building Consumables": ("Paint", "Adhesives", "Sealants"), "Tools": ("Hand Tools", "Power Tools"),
                 "Fasteners": ("Screws", "Anchors"), "Electrical": ("Switches", "Wire"),
                 "Plumbing": ("Fittings", "Valves")},
    "Health": {"Supplements": ("Vitamins", "Minerals"), "Personal Care": ("Oral Care", "First Aid")},
    "Home and Garden": {"Kitchen": ("Cookware", "Utensils", "Storage"), "Furniture": ("Seating", "Tables", "Shelving"),
                        "Decor": ("Lighting", "Textiles", "Wall Art"), "Garden": ("Planters", "Watering", "Seeds"),
                        "Cleaning": ("Detergents", "Cleaning Tools")},
    "Office": {"Supplies": ("Paper", "Writing", "Filing"), "Furniture": ("Desks", "Chairs")},
    "Pet Supplies": {"Dogs": ("Food", "Toys", "Beds"), "Cats": ("Food", "Litter", "Toys")},
    "Sports and Outdoors": {"Fitness": ("Weights", "Yoga"), "Camping": ("Tents", "Cooking"), "Cycling": ("Parts",)},
    "Toys and Games": {"Toys": ("Building Sets", "Dolls", "Outdoor Toys"), "Games": ("Board Games", "Puzzles")},
}

PATHS: tuple[str, ...] = tuple(sorted(
    path
    for root, groups in _TREE.items()
    for path in [root] + [f"{root} > {g}" for g in groups]
    + [f"{root} > {g} > {leaf}" for g, leaves in groups.items() for leaf in leaves]))


def search(q: str, limit: int = 20) -> list[str]:
    words = q.casefold().split()
    if not words:
        return list(PATHS[:limit])
    hits = [p for p in PATHS if all(w in p.casefold() for w in words)]
    hits.sort(key=lambda p: (not p.rsplit(" > ", 1)[-1].casefold().startswith(words[0]), len(p), p))
    return hits[:limit]
