#!/usr/bin/env python3
"""Build every brand artefact of BlackBox from the delivered intro animation.

The delivered animation is the single source of truth of the brand.  The
mark of the landing site, the icon of the launcher and the intro of the
application are three views of the same geometry, and the geometry lives
in that one file:

    assets/brand/source/logo-intro.json

This script reads it, works out where every piece of the mark ends up and
writes the artefacts that are deployed:

    assets/brand/blackbox-mark.svg                    the mark of the project
    assets/brand/blackbox-mark.png                    a raster of the mark
    assets/brand/blackbox-logo-intro.json             the intro animation
    android/app/src/main/res/drawable/ic_launcher_foreground.xml
    android/app/src/main/res/drawable/ic_launcher_background.xml
    android/app/src/main/res/drawable/ic_launcher_monochrome.xml
    android/app/src/main/res/mipmap-anydpi/ic_launcher.xml
    android/app/src/main/res/mipmap-anydpi/ic_launcher_round.xml
    android/app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml
    android/app/src/main/res/mipmap-anydpi-v26/ic_launcher_round.xml
    android/app/src/main/res/raw/blackbox_logo_intro.json
    web/brand/mark.js                                 the mark and the timeline
    web/brand/blackbox-logo-intro.json                the intro animation

The script has no dependencies beyond the standard library.  Pillow is only
used for the raster preview and is optional.

    python3 tools/build_brand.py          # write the artefacts
    python3 tools/build_brand.py --check  # fail when they are out of date

The mark is an open package seen from above: thirteen pieces of a box that
stands on its corner, with a download arrow that drops into the opening.
Every piece is white or a light gray, the arrow is the lime of the brand.
The dark rounded tile that carries the mark is the surface behind it, it
is the background of the launcher icon and the backdrop of the intro.
"""

import json
import math
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The delivered animation.  It is the source of the whole brand.
SOURCE = "assets/brand/source/logo-intro.json"

# ---------------------------------------------------------------------------
# The colours of the brand
# ---------------------------------------------------------------------------

# The canvas of the mark of the project.
MARK_SIZE = 512

# The canvas of the launcher icon of the Android client.  Every launcher
# reserves the middle 72 of the 108 units for the foreground.
ICON_SIZE = 108
ICON_SAFE = 66.0

# The canvas of the legacy icon: a rounded square in the middle of the
# 108 units.
LEGACY_RADIUS = 24.0
LEGACY_SIDE = ICON_SIZE - 2 * LEGACY_RADIUS

# The animation itself.
FRAMES = 96
FRAME_RATE = 24


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def fmt(value):
    """A number of a path, without a useless decimal."""
    if isinstance(value, int):
        return str(value)
    rounded = round(float(value), 3)
    if rounded == int(rounded):
        return str(int(rounded))
    return str(rounded)


def path_data(points, close=True):
    """The points of a shape as the data of an SVG path."""
    if not points:
        return ""
    head = "M{} {}".format(fmt(points[0][0]), fmt(points[0][1]))
    tail = " ".join("L{} {}".format(fmt(x), fmt(y)) for x, y in points[1:])
    return head + (" " + tail if tail else "") + (" Z" if close else "")


def xml_path_data(points):
    """The points of a shape as the data of a vector drawable."""
    if not points:
        return ""
    head = "M{},{}".format(fmt(points[0][0]), fmt(points[0][1]))
    tail = "".join("L{},{}".format(fmt(x), fmt(y)) for x, y in points[1:])
    return head + tail + "Z"


def hex_of(colour):
    """The colour of a fill of the animation as a hexadecimal string."""
    return "#" + "".join(
        "{:02X}".format(max(0, min(255, int(round(channel * 255)))))
        for channel in colour[:3]
    )


def final_value(prop, default):
    """The value of a property of the animation at the end of the timeline.

    An animated property ends at the value of its last keyframe, a static
    one always has the same value.
    """
    if prop is None:
        return default
    if prop.get("a") == 0:
        return prop["k"]
    keyframes = prop.get("k") or []
    if not keyframes:
        return default
    return keyframes[-1].get("s", default)


def number(value, fallback=0.0):
    """The first number of a value that may be a list."""
    if isinstance(value, (list, tuple)):
        return float(value[0]) if value else fallback
    if value is None:
        return fallback
    return float(value)


def compose(position, rotation, scale, anchor):
    """The transformation of a layer of the animation.

    The shape of a layer lives in the space of the layer, its anchor is
    the middle of that space.  The layer transform moves the anchor to the
    position of the layer, turns it and scales it.  The result is a
    function that maps a point of the shape to a point of the canvas.
    """
    px = number(position[0] if position else 0.0)
    py = number(position[1] if position else 0.0)
    angle = math.radians(number(rotation, 0.0))
    sx = number(scale[0] if scale else 100.0, 100.0) / 100.0
    sy = number(scale[1] if scale else 100.0, 100.0) / 100.0
    ax = number(anchor[0] if anchor else 0.0)
    ay = number(anchor[1] if anchor else 0.0)
    cos = math.cos(angle)
    sin = math.sin(angle)

    def transform(point):
        x = (point[0] - ax) * sx
        y = (point[1] - ay) * sy
        return (px + x * cos - y * sin, py + x * sin + y * cos)

    return transform


def shape_groups(layer):
    """The groups of shapes of a layer of the animation.

    A layer carries either one list of shapes or a list of groups.  Both
    spellings exist in Lottie, therefore both are understood.
    """
    shapes = layer.get("shapes") or []
    if any(shape.get("ty") == "gr" for shape in shapes):
        for shape in shapes:
            if shape.get("ty") == "gr":
                yield shape.get("it") or []
        return
    if shapes:
        yield shapes


def group_transform(items):
    """The transformation of a group of shapes."""
    for item in items:
        if item.get("ty") == "tr":
            return (
                final_value(item.get("p"), [0, 0]),
                final_value(item.get("r"), 0),
                final_value(item.get("s"), [100, 100]),
                final_value(item.get("a"), [0, 0]),
            )
    return ([0, 0], 0, [100, 100], [0, 0])


def layer_transform(layer):
    """The transformation of a layer of the animation."""
    transform = layer.get("ks") or {}
    return (
        final_value(transform.get("p"), [0, 0, 0]),
        final_value(transform.get("r"), 0),
        final_value(transform.get("s"), [100, 100, 100]),
        final_value(transform.get("a"), [0, 0, 0]),
    )


def collect_pieces(document):
    """The pieces of the mark, in the order in which they are drawn.

    Every piece carries its name, the colour of its face and the points of
    its outline on the canvas of the animation.  A Lottie document draws
    its layers from the last one to the first one, therefore the list is
    built backwards: the arrow is the frontmost piece and it is painted
    last.

    The rounded tile that carries the mark is not a piece of the mark: it
    is the surface behind it and it becomes the background of the launcher
    icon.
    """
    pieces = []
    for layer in reversed(document.get("layers") or []):
        if layer.get("ty") != 4:
            # A solid layer is the background of the animation.
            continue
        outer = layer_transform(layer)
        for items in shape_groups(layer):
            inner = group_transform(items)
            geometry = None
            fill = None
            for item in items:
                kind = item.get("ty")
                if kind == "sh":
                    geometry = item
                elif kind == "fl":
                    fill = item
            if geometry is None or fill is None:
                continue
            inner_map = compose(*inner)
            outer_map = compose(*outer)
            vertices = (geometry.get("ks") or {}).get("k", {}).get("v") or []
            points = [outer_map(inner_map((v[0], v[1]))) for v in vertices]
            pieces.append(
                {
                    "name": layer.get("nm", "piece"),
                    "colour": hex_of(final_value(fill.get("c"), [1, 1, 1, 1])),
                    "points": points,
                }
            )
    return pieces


def bounds(points):
    """The smallest rectangle that holds a list of points."""
    xs = [point[0] for point in points]
    ys = [point[1] for point in points]
    return min(xs), min(ys), max(xs), max(ys)


def palette(document):
    """The colours of the brand, read from the delivered animation.

    The palette is not written down anywhere else: the surface is the
    colour of the background layer, the tile is the colour of the rounded
    tile that carries the mark, the accent is the colour of the arrow and
    the two grays are the lightest and the darkest face of the box.
    """
    surface = "#080B11"
    tile = "#0E1117"
    faces = []
    accent = "#57E51C"

    for layer in document.get("layers") or []:
        name = layer.get("nm", "")
        if layer.get("ty") == 1:
            # The solid layer is the background of the animation.
            surface = layer.get("sc", surface).upper()
            continue
        for items in shape_groups(layer):
            fill = None
            for item in items:
                if item.get("ty") == "fl":
                    fill = item
                    break
            if fill is None:
                continue
            colour = hex_of(final_value(fill.get("c"), [1, 1, 1, 1]))
            if "tile" in name.lower():
                tile = colour
            elif "arrow" in name.lower():
                accent = colour
            else:
                faces.append(colour)

    faces.sort()
    mark = faces[-1] if faces else "#F5F7FA"
    shaded = faces[len(faces) // 2] if faces else "#D1D9E0"
    return {
        "surface": surface,
        "tile": tile,
        "accent": accent,
        "mark": mark,
        "shaded": shaded,
    }


def frame_pieces(pieces, size):
    """The pieces of the mark moved into a square frame of their own.

    The mark keeps its shape, it is scaled so that its largest side fills
    the frame and it is centred in it.
    """
    points = [point for piece in pieces for point in piece["points"]]
    min_x, min_y, max_x, max_y = bounds(points)
    width = max_x - min_x
    height = max_y - min_y
    longest = max(width, height)
    if longest <= 0:
        return pieces, 1.0
    scale = float(size) / longest
    middle_x = min_x + width / 2.0
    middle_y = min_y + height / 2.0
    framed = []
    for piece in pieces:
        framed.append(
            {
                "name": piece["name"],
                "colour": piece["colour"],
                "points": [
                    (
                        size / 2.0 + (point[0] - middle_x) * scale,
                        size / 2.0 + (point[1] - middle_y) * scale,
                    )
                    for point in piece["points"]
                ],
            }
        )
    return framed, scale


def fit_into(pieces, target, origin):
    """The pieces of the mark fitted into a box of the given size.

    The box is described by its middle and by the length of its side.  The
    mark keeps its shape: the largest of its two sides is scaled to the
    length of the box and the mark is centred in it.
    """
    points = [point for piece in pieces for point in piece["points"]]
    min_x, min_y, max_x, max_y = bounds(points)
    width = max_x - min_x
    height = max_y - min_y
    longest = max(width, height)
    if longest <= 0:
        return pieces, 1.0
    scale = float(target) / longest
    middle_x = min_x + width / 2.0
    middle_y = min_y + height / 2.0
    fitted = []
    for piece in pieces:
        fitted.append(
            {
                "name": piece["name"],
                "colour": piece["colour"],
                "points": [
                    (
                        origin[0] + (point[0] - middle_x) * scale,
                        origin[1] + (point[1] - middle_y) * scale,
                    )
                    for point in piece["points"]
                ],
            }
        )
    return fitted, scale


def dump_json(value, level=0):
    """A readable JSON document whose short lists stay on one line."""
    pad = " " * level
    inner = " " * (level + 1)
    if isinstance(value, dict):
        if not value:
            return "{}"
        items = [
            "{}{}: {}".format(inner, json.dumps(key), dump_json(item, level + 1))
            for key, item in value.items()
        ]
        return "{\n" + ",\n".join(items) + "\n" + pad + "}"
    if isinstance(value, list):
        if not value:
            return "[]"
        if all(isinstance(item, (int, float)) for item in value):
            return "[" + ", ".join(json.dumps(item) for item in value) + "]"
        items = [inner + dump_json(item, level + 1) for item in value]
        return "[\n" + ",\n".join(items) + "\n" + pad + "]"
    return json.dumps(value)


# ---------------------------------------------------------------------------
# The static mark
# ---------------------------------------------------------------------------


def build_svg(pieces):
    """The mark as a standalone SVG."""
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {0} {0}" width="{0}"'
        ' height="{0}" role="img" aria-label="BlackBox">'.format(MARK_SIZE),
        "  <title>BlackBox</title>",
    ]
    for piece in pieces:
        parts.append(
            '  <path d="{0}" fill="{1}"/>'.format(
                path_data(piece["points"]), piece["colour"]
            )
        )
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def build_preview(pieces):
    """A raster of the mark, to look at it without a drawing program."""
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        return None

    size = MARK_SIZE
    scale = size / float(MARK_SIZE)
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    def colour(value):
        value = value.lstrip("#")
        return (int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16), 255)

    for piece in pieces:
        draw.polygon(
            [(point[0] * scale, point[1] * scale) for point in piece["points"]],
            fill=colour(piece["colour"]),
        )
    return image


# ---------------------------------------------------------------------------
# The launcher icon of the Android client
# ---------------------------------------------------------------------------


def build_icon_foreground(pieces):
    """The mark as a vector drawable for the adaptive icon."""
    fitted, _ = fit_into(pieces, ICON_SAFE, (ICON_SIZE / 2.0, ICON_SIZE / 2.0))
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<vector xmlns:android="http://schemas.android.com/apk/res/android"',
        '    android:width="108dp"',
        '    android:height="108dp"',
        '    android:viewportWidth="108"',
        '    android:viewportHeight="108">',
    ]
    for piece in fitted:
        lines.append("    <path")
        lines.append('        android:fillColor="{0}"'.format(piece["colour"]))
        lines.append(
            '        android:pathData="{0}" />'.format(xml_path_data(piece["points"]))
        )
    lines.append("</vector>")
    return "\n".join(lines) + "\n"


def build_icon_background(colours):
    """The background of the adaptive icon.

    It is the colour of the tile that carries the mark, so the icon of the
    launcher and the intro of the client look like one thing.
    """
    return "\n".join(
        [
            '<?xml version="1.0" encoding="utf-8"?>',
            '<vector xmlns:android="http://schemas.android.com/apk/res/android"',
            '    android:width="108dp"',
            '    android:height="108dp"',
            '    android:viewportWidth="108"',
            '    android:viewportHeight="108">',
            "    <path",
            '        android:fillColor="{0}"'.format(colours["tile"]),
            '        android:pathData="M0,0h108v108h-108z" />',
            "</vector>",
            "",
        ]
    )


def build_legacy_icon(pieces, colours):
    """The icon for the launchers that do not know the adaptive icons."""
    radius = LEGACY_RADIUS
    side = LEGACY_SIDE
    # The rounded square lies in the middle of the canvas.
    left = (ICON_SIZE - side) / 2.0
    right = left + side
    top = left
    bottom = top + side
    rounded = (
        "M{x0},{top} H{x1} A{r},{r} 0 0,1 {right},{y0} V{y1} "
        "A{r},{r} 0 0,1 {x1},{bottom} H{x0} A{r},{r} 0 0,1 {left},{y1} "
        "V{y0} A{r},{r} 0 0,1 {x0},{top} Z"
    ).format(
        r=fmt(radius),
        x0=fmt(left + radius),
        x1=fmt(right - radius),
        y0=fmt(top + radius),
        y1=fmt(bottom - radius),
        left=fmt(left),
        right=fmt(right),
        top=fmt(top),
        bottom=fmt(bottom),
    )
    fitted, _ = fit_into(
        pieces, LEGACY_SIDE - 12.0, (ICON_SIZE / 2.0, ICON_SIZE / 2.0)
    )
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<vector xmlns:android="http://schemas.android.com/apk/res/android"',
        '    android:width="108dp"',
        '    android:height="108dp"',
        '    android:viewportWidth="108"',
        '    android:viewportHeight="108">',
        "    <path",
        '        android:fillColor="{0}"'.format(colours["tile"]),
        '        android:pathData="{0}" />'.format(rounded),
    ]
    for piece in fitted:
        lines.append("    <path")
        lines.append('        android:fillColor="{0}"'.format(piece["colour"]))
        lines.append(
            '        android:pathData="{0}" />'.format(xml_path_data(piece["points"]))
        )
    lines.append("</vector>")
    return "\n".join(lines) + "\n"


def build_icon_monochrome(pieces):
    """The monochrome layer of the adaptive icon.

    The launcher tints this layer with the colour of its theme, therefore
    the whole mark is drawn in one colour: the pieces keep their place and
    their shape, only their colour is left out.
    """
    fitted, _ = fit_into(pieces, ICON_SAFE, (ICON_SIZE / 2.0, ICON_SIZE / 2.0))
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<vector xmlns:android="http://schemas.android.com/apk/res/android"',
        '    android:width="108dp"',
        '    android:height="108dp"',
        '    android:viewportWidth="108"',
        '    android:viewportHeight="108">',
    ]
    for piece in fitted:
        lines.append("    <path")
        lines.append('        android:fillColor="#FFFFFFFF"')
        lines.append(
            '        android:pathData="{0}" />'.format(xml_path_data(piece["points"]))
        )
    lines.append("</vector>")
    return "\n".join(lines) + "\n"


def build_adaptive_icon():
    """The adaptive icon of the client."""
    return "\n".join(
        [
            '<?xml version="1.0" encoding="utf-8"?>',
            '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">',
            '    <background android:drawable="@drawable/ic_launcher_background" />',
            '    <foreground android:drawable="@drawable/ic_launcher_foreground" />',
            '    <monochrome android:drawable="@drawable/ic_launcher_monochrome" />',
            "</adaptive-icon>",
            "",
        ]
    )


# ---------------------------------------------------------------------------
# The intro animation
# ---------------------------------------------------------------------------


def build_lottie(document):
    """The intro animation as a Lottie document.

    The delivered animation is used as it is, only the name of the document
    carries the name of the product.
    """
    branded = dict(document)
    branded["nm"] = "BlackBox logo intro"
    return dump_json(branded) + "\n"


def build_timeline(document):
    """The timeline of the intro: the first frame and the length of a piece."""
    timeline = []
    for layer in document.get("layers") or []:
        transform = layer.get("ks") or {}
        position = transform.get("p") or {}
        if position.get("a") != 1:
            continue
        keyframes = position.get("k") or []
        if len(keyframes) < 2:
            continue
        start = keyframes[0].get("t", 0)
        end = keyframes[-1].get("t", start)
        timeline.append(
            {
                "name": layer.get("nm", "piece"),
                "start": int(start),
                "length": int(end - start),
            }
        )
    return timeline


# ---------------------------------------------------------------------------
# The landing site
# ---------------------------------------------------------------------------


def build_web_module(pieces, timeline, colours):
    """The mark and the timeline as a module of the landing site."""
    parts = []
    parts.append("// The brand of BlackBox, generated by tools/build_brand.py.")
    parts.append("//")
    parts.append("// The module carries the markup of the mark and the timeline of the")
    parts.append("// intro, so that the page and the Lottie of the Android client are")
    parts.append("// animated by the same plan.")
    parts.append("")
    parts.append("export const BRAND_SURFACE = '{0}';".format(colours["surface"]))
    parts.append("export const BRAND_TILE = '{0}';".format(colours["tile"]))
    parts.append("export const BRAND_ACCENT = '{0}';".format(colours["accent"]))
    parts.append("export const BRAND_MARK = '{0}';".format(colours["mark"]))
    parts.append("export const BRAND_SHADED = '{0}';".format(colours["shaded"]))
    parts.append("export const BRAND_VIEWBOX = '0 0 {0} {0}';".format(MARK_SIZE))
    parts.append("")
    parts.append("/** The pieces of the mark, in the order of the layers. */")
    parts.append("export const BRAND_PIECES = [")
    for piece in pieces:
        parts.append(
            "    {{ name: '{0}', colour: '{1}', path: '{2}' }},".format(
                piece["name"],
                piece["colour"],
                path_data(piece["points"]),
            )
        )
    parts.append("];")
    parts.append("")
    parts.append("/**")
    parts.append(" * The timeline of the intro: the first frame and the number of frames")
    parts.append(" * every piece of the mark needs to reach its place.")
    parts.append(" */")
    parts.append("export const BRAND_TIMELINE = [")
    for entry in timeline:
        parts.append(
            "    {{ name: '{0}', start: {1}, length: {2} }},".format(
                entry["name"], entry["start"], entry["length"]
            )
        )
    parts.append("];")
    parts.append("")
    parts.append("/** The length of the whole animation in milliseconds. */")
    parts.append("export const BRAND_DURATION = {0};".format(int(FRAMES / FRAME_RATE * 1000)))
    parts.append("")
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# The artefacts
# ---------------------------------------------------------------------------


def artefacts():
    """Every artefact of the brand, as a map of path to content."""
    document = load_source()
    pieces = collect_pieces(document)
    framed, _ = frame_pieces(pieces, MARK_SIZE)
    timeline = build_timeline(document)
    colours = palette(document)

    lottie = build_lottie(document)
    mark = build_svg(framed)
    return {
        "assets/brand/blackbox-mark.svg": mark,
        "assets/brand/blackbox-logo-intro.json": lottie,
        # The animation is deployed twice: the Android client reads it from
        # its resources, the landing site from its own directory.  Both
        # copies are written from the same bytes, so they cannot drift.
        "android/app/src/main/res/raw/blackbox_logo_intro.json": lottie,
        "web/brand/blackbox-logo-intro.json": lottie,
        # The mark is the icon of the landing site and of the browser tab.
        "web/brand/blackbox-mark.svg": mark,
        "android/app/src/main/res/drawable/ic_launcher_foreground.xml": build_icon_foreground(pieces),
        "android/app/src/main/res/drawable/ic_launcher_background.xml": build_icon_background(colours),
        "android/app/src/main/res/drawable/ic_launcher_monochrome.xml": build_icon_monochrome(pieces),
        "android/app/src/main/res/mipmap-anydpi/ic_launcher.xml": build_legacy_icon(pieces, colours),
        "android/app/src/main/res/mipmap-anydpi/ic_launcher_round.xml": build_legacy_icon(pieces, colours),
        "android/app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml": build_adaptive_icon(),
        "android/app/src/main/res/mipmap-anydpi-v26/ic_launcher_round.xml": build_adaptive_icon(),
        "web/brand/mark.js": build_web_module(framed, timeline, colours),
    }


def load_source():
    """The delivered animation."""
    with open(os.path.join(ROOT, SOURCE), "r", encoding="utf-8") as handle:
        return json.load(handle)


def palette_guards():
    """The places outside of the generator that carry the palette.

    The colours of the client and of the page are written down there, and
    they have to be the colours of the delivered animation.  The check
    below makes sure that they cannot drift apart.
    """
    colours = palette(load_source())
    android = {
        "android/app/src/main/res/values/colors.xml": {
            "background": colours["surface"],
            "primary": colours["accent"],
            "brand_surface": colours["surface"],
            "brand_surface_raised": colours["tile"],
            "brand_accent": colours["accent"],
            "brand_mark": colours["mark"],
            "brand_mark_shaded": colours["shaded"],
        },
        "web/landing.css": {
            "--surface": colours["surface"],
            "--surface-raised": colours["tile"],
            "--accent": colours["accent"],
            "--mark": colours["mark"],
            "--mark-shaded": colours["shaded"],
        },
    }
    guards = []
    for path, entries in sorted(android.items()):
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            guards.append((path, "is missing"))
            continue
        with open(full, "r", encoding="utf-8") as handle:
            text = handle.read().lower()
        for name, colour in sorted(entries.items()):
            wanted = colour.lower()
            # The Android resources write a colour with its alpha channel,
            # the page writes it without one.
            spellings = (wanted, "#ff" + wanted[1:])
            if not any(spelling in text for spelling in spellings):
                guards.append((path, "does not carry the colour {} of {}".format(colour, name)))
    return guards


def main(argv):
    check = "--check" in argv[1:]
    files = artefacts()

    if check:
        stale = []
        for path, content in sorted(files.items()):
            full = os.path.join(ROOT, path)
            if not os.path.exists(full):
                stale.append(path + " is missing")
                continue
            with open(full, "r", encoding="utf-8") as handle:
                if handle.read() != content:
                    stale.append(path + " is out of date")
        for path, reason in palette_guards():
            stale.append("{} {}".format(path, reason))
        if stale:
            for line in stale:
                sys.stderr.write("error: " + line + "\n")
            sys.stderr.write("run `python3 tools/build_brand.py` to rebuild the brand\n")
            return 1
        print("the brand is in sync with tools/build_brand.py")
        return 0

    for path, content in sorted(files.items()):
        full = os.path.join(ROOT, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        print("wrote", path)

    document = load_source()
    framed, _ = frame_pieces(collect_pieces(document), MARK_SIZE)
    preview = build_preview(framed)
    if preview is not None:
        preview.save(os.path.join(ROOT, "assets/brand/blackbox-mark.png"))
        print("wrote assets/brand/blackbox-mark.png")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
