#!/usr/bin/env python3
"""Build every brand artefact of Whorrent from a single description.

The launcher icon, the mark of the landing site and the intro animation are
three views of the same geometry.  The geometry lives in this file and
nowhere else, so a change of the mark has to be made once and every
artefact follows:

    python3 tools/build_brand.py          # write the artefacts
    python3 tools/build_brand.py --check  # fail when they are out of date

The script has no dependencies beyond the standard library.  It writes:

    assets/brand/whorrent-mark.svg                  the mark of the project
    assets/brand/whorrent-mark.png                  a raster of the mark
    assets/brand/whorrent-logo-intro.json           the intro animation
    android/app/src/main/res/drawable/ic_launcher_foreground.xml
    android/app/src/main/res/drawable/ic_launcher_background.xml
    android/app/src/main/res/mipmap-anydpi/ic_launcher.xml
    android/app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml
    android/app/src/main/res/mipmap-anydpi-v26/ic_launcher_round.xml
    android/app/src/main/res/raw/whorrent_logo_intro.json
    web/brand/mark.js                               the mark and the timeline
    web/brand/whorrent-logo-intro.json              the intro animation

The mark is an open package seen from above: nine pieces of a box that
stands on its corner, with a download arrow that drops into the opening.
Every piece is white or a light gray, the arrow is the lime of the brand.
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---------------------------------------------------------------------------
# The geometry of the mark
# ---------------------------------------------------------------------------

# The colours of the brand.
WHITE = "#FFFFFF"
SHADED = "#CED5DF"
GREEN = "#85FD0F"

# The colour of the surface behind the mark.  The launcher icon and the
# intro screen share it, so the transition from the icon to the intro is
# invisible.
SURFACE = "#080B11"
SURFACE_ICON = "#0E1219"

# The pieces of the mark.  The points are the corners of the piece in the
# space of the artwork that was delivered (2048 pixels wide).  The order of
# the list is the order of the layers: the arrow is drawn last and lies on
# top of the box.
#
# Every piece carries its own part of the timeline: the frame it starts
# moving at, the number of frames the movement takes and the direction it
# comes from.
PIECES = [
    {
        "name": "back-left",
        "colour": WHITE,
        "points": [
            (614, 977), (614, 714), (724, 674), (724, 807), (730, 807),
            (890, 747), (890, 614), (1023, 564), (1023, 828),
        ],
        "start": 0, "length": 20, "dx": -240.0, "dy": -170.0, "rotate": -14.0,
    },
    {
        "name": "back-right",
        "colour": SHADED,
        "points": [
            (1022, 564), (1158, 616), (1158, 877), (1022, 828),
        ],
        "start": 4, "length": 20, "dx": 240.0, "dy": -170.0, "rotate": 14.0,
    },
    {
        "name": "right-lip",
        "colour": SHADED,
        "points": [
            (1433, 977), (1181, 886), (1181, 757), (1322, 810), (1324, 674),
            (1432, 714),
        ],
        "start": 10, "length": 20, "dx": 280.0, "dy": -80.0, "rotate": 10.0,
    },
    {
        "name": "right-tab",
        "colour": WHITE,
        "points": [
            (1296, 772), (1229, 747), (1229, 699), (1296, 674),
        ],
        "start": 14, "length": 18, "dx": 190.0, "dy": -130.0, "rotate": 8.0,
    },
    {
        "name": "left-tab",
        "colour": SHADED,
        "points": [
            (752, 772), (751, 675), (818, 699), (818, 747),
        ],
        "start": 16, "length": 18, "dx": -190.0, "dy": -130.0, "rotate": -8.0,
    },
    {
        "name": "front-left",
        "colour": WHITE,
        "points": [
            (818, 1397), (614, 1309), (614, 1021), (817, 946),
        ],
        "start": 18, "length": 20, "dx": -280.0, "dy": 140.0, "rotate": -10.0,
    },
    {
        "name": "front-right",
        "colour": SHADED,
        "points": [
            (1229, 1397), (1229, 945), (1433, 1020), (1433, 1309),
        ],
        "start": 22, "length": 20, "dx": 280.0, "dy": 140.0, "rotate": 10.0,
    },
    {
        "name": "front-bottom-left",
        "colour": WHITE,
        "points": [
            (847, 1169), (1021, 1244), (1023, 1294), (1024, 1484), (847, 1408),
        ],
        "start": 26, "length": 20, "dx": -130.0, "dy": 250.0, "rotate": -8.0,
    },
    {
        "name": "front-bottom-right",
        "colour": SHADED,
        "points": [
            (1023, 1294), (1199, 1219), (1200, 1409), (1024, 1484),
        ],
        "start": 30, "length": 20, "dx": 130.0, "dy": 250.0, "rotate": 8.0,
    },
    {
        "name": "arrow",
        "colour": GREEN,
        "points": [
            (1023, 1147), (929, 1049), (958, 1021), (1002, 1063),
            (1002, 919), (1045, 919), (1045, 1063), (1089, 1021), (1118, 1049),
        ],
        "start": 46, "length": 18, "dx": 0.0, "dy": -460.0, "rotate": 0.0,
    },
]

# The box of the mark in the space of the artwork.
ART_X = 614
ART_Y = 564
ART_W = 819
ART_H = 920

# The canvas of the mark of the project.
MARK_SIZE = 512
MARK_SCALE = 0.5
MARK_X = (MARK_SIZE - ART_W * MARK_SCALE) / 2.0
MARK_Y = (MARK_SIZE - ART_H * MARK_SCALE) / 2.0

# The canvas of the launcher icon of the Android client.  Every launcher
# reserves the middle 72 of the 108 units for the foreground.
ICON_SIZE = 108
ICON_HEIGHT = 66.0
ICON_SCALE = ICON_HEIGHT / ART_H
ICON_X = (ICON_SIZE - ART_W * ICON_SCALE) / 2.0
ICON_Y = (ICON_SIZE - ICON_HEIGHT) / 2.0

# The canvas of the intro animation: a phone in portrait.
ANIM_W = 720
ANIM_H = 1280
ANIM_SCALE = 0.545
ANIM_W_MARK = ART_W * ANIM_SCALE
ANIM_X = (ANIM_W - ANIM_W_MARK) / 2.0
ANIM_Y = 0.46 * ANIM_H - ART_H * ANIM_SCALE / 2.0

# The animation itself.
FRAMES = 96
FRAME_RATE = 24

# The easings of the timeline.  The pieces of the box glide in, the arrow
# falls into the opening.
EASE_PIECES_OUT = {"x": [0.42], "y": [0]}
EASE_PIECES_IN = {"x": [0.58], "y": [1]}
EASE_ARROW_OUT = {"x": [0], "y": [0]}
EASE_ARROW_IN = {"x": [0.58], "y": [1]}

# The order of the layers of the box, from the back to the front.  The
# arrow is always the frontmost layer.
PIECE_ORDER = [
    "back-left",
    "back-right",
    "right-lip",
    "right-tab",
    "left-tab",
    "front-left",
    "front-right",
    "front-bottom-left",
    "front-bottom-right",
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def piece_by_name(name):
    for piece in PIECES:
        if piece["name"] == name:
            return piece
    raise KeyError(name)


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


def centroid(points):
    """The middle of a polygon, the area weighted one."""
    area = 0.0
    cx = 0.0
    cy = 0.0
    count = len(points)
    for index in range(count):
        x0, y0 = points[index]
        x1, y1 = points[(index + 1) % count]
        cross = x0 * y1 - x1 * y0
        area += cross
        cx += (x0 + x1) * cross
        cy += (y0 + y1) * cross
    area *= 0.5
    if abs(area) < 1e-6:
        # A degenerate polygon falls back to the middle of its corners.
        return (
            sum(p[0] for p in points) / count,
            sum(p[1] for p in points) / count,
        )
    return (cx / (6.0 * area), cy / (6.0 * area))


def rgb(colour):
    """A colour of the brand as the components that Lottie expects."""
    colour = colour.lstrip("#")
    return [
        round(int(colour[index:index + 2], 16) / 255.0, 4) for index in (0, 2, 4)
    ] + [1.0]


def map_point(point, scale, origin_x, origin_y, source_x=ART_X, source_y=ART_Y):
    """A point of the artwork in the space of a canvas."""
    return (
        origin_x + (point[0] - source_x) * scale,
        origin_y + (point[1] - source_y) * scale,
    )


def mark_point(point):
    """A point of the artwork in the canvas of the mark."""
    return map_point(point, MARK_SCALE, MARK_X, MARK_Y)


def icon_point(point):
    """A point of the artwork in the canvas of the launcher icon."""
    return map_point(point, ICON_SCALE, ICON_X, ICON_Y)


def anim_point(point):
    """A point of the artwork in the canvas of the animation."""
    return map_point(point, ANIM_SCALE, ANIM_X, ANIM_Y)


# ---------------------------------------------------------------------------
# The static mark
# ---------------------------------------------------------------------------


def build_svg():
    """The mark as a standalone SVG."""
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {0} {0}" width="{0}"'
        ' height="{0}" role="img" aria-label="Whorrent">'.format(MARK_SIZE),
        "  <title>Whorrent</title>",
    ]
    for piece in PIECES:
        parts.append(
            '  <path d="{0}" fill="{1}"/>'.format(
                path_data([mark_point(p) for p in piece["points"]]), piece["colour"]
            )
        )
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def build_preview():
    """A raster of the mark, to look at it without a drawing program."""
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        return None

    size = MARK_SIZE
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    def colour(value):
        value = value.lstrip("#")
        return (int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16), 255)

    for piece in PIECES:
        draw.polygon(
            [mark_point(p) for p in piece["points"]], fill=colour(piece["colour"])
        )
    return image


# ---------------------------------------------------------------------------
# The launcher icon of the Android client
# ---------------------------------------------------------------------------


def build_icon_foreground():
    """The mark as a vector drawable for the adaptive icon."""
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<vector xmlns:android="http://schemas.android.com/apk/res/android"',
        '    android:width="108dp"',
        '    android:height="108dp"',
        '    android:viewportWidth="108"',
        '    android:viewportHeight="108">',
    ]
    for piece in PIECES:
        lines.append("    <path")
        lines.append('        android:fillColor="{0}"'.format(piece["colour"]))
        lines.append(
            '        android:pathData="{0}" />'.format(
                xml_path_data([icon_point(p) for p in piece["points"]])
            )
        )
    lines.append("</vector>")
    return "\n".join(lines) + "\n"


def build_icon_background():
    """The background of the adaptive icon."""
    return "\n".join(
        [
            '<?xml version="1.0" encoding="utf-8"?>',
            '<vector xmlns:android="http://schemas.android.com/apk/res/android"',
            '    android:width="108dp"',
            '    android:height="108dp"',
            '    android:viewportWidth="108"',
            '    android:viewportHeight="108">',
            "    <path",
            '        android:fillColor="{0}"'.format(SURFACE_ICON),
            '        android:pathData="M0,0h108v108h-108z" />',
            "</vector>",
            "",
        ]
    )


def build_legacy_icon():
    """The icon for the launchers that do not know the adaptive icons."""
    radius = 24.0
    side = ICON_SIZE - 2 * radius
    rounded = (
        "M{r},{r} H{s} A{r},{r} 0 0,1 {v},{r} V{s} "
        "A{r},{r} 0 0,1 {s},{v} H{r} A{r},{r} 0 0,1 0,{s} V{r} "
        "A{r},{r} 0 0,1 {r},0 Z"
    ).format(r=fmt(radius), s=fmt(side), v=fmt(ICON_SIZE))
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<vector xmlns:android="http://schemas.android.com/apk/res/android"',
        '    android:width="108dp"',
        '    android:height="108dp"',
        '    android:viewportWidth="108"',
        '    android:viewportHeight="108">',
        "    <path",
        '        android:fillColor="{0}"'.format(SURFACE_ICON),
        '        android:pathData="{0}" />'.format(rounded),
    ]
    for piece in PIECES:
        lines.append("    <path")
        lines.append('        android:fillColor="{0}"'.format(piece["colour"]))
        lines.append(
            '        android:pathData="{0}" />'.format(
                xml_path_data([icon_point(p) for p in piece["points"]])
            )
        )
    lines.append("</vector>")
    return "\n".join(lines) + "\n"


def build_icon_monochrome():
    """The monochrome layer of the adaptive icon.

    The launcher tints this layer with the colour of its theme, therefore
    only the shape of the arrow is drawn: it is the part of the mark that
    stays readable when the whole mark is one colour.
    """
    arrow = piece_by_name("arrow")
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<vector xmlns:android="http://schemas.android.com/apk/res/android"',
        '    android:width="108dp"',
        '    android:height="108dp"',
        '    android:viewportWidth="108"',
        '    android:viewportHeight="108">',
        "    <path",
        '        android:fillColor="#FFFFFFFF"',
        '        android:pathData="{0}" />'.format(
            xml_path_data([icon_point(p) for p in arrow["points"]])
        ),
        "</vector>",
    ]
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


def lottie_layer(piece):
    """A piece of the mark as a layer of the animation."""
    name = piece["name"]
    start = piece["start"]
    length = piece["length"]
    is_arrow = name == "arrow"

    # The layer turns around the middle of the piece, so the centre of the
    # piece is the anchor of the layer.  The corners of the shape are the
    # corners of the piece in the canvas of the animation, exactly like a
    # shape of a hand drawn Lottie document.
    middle = anim_point(centroid(piece["points"]))
    vertices = []
    for point in piece["points"]:
        x, y = anim_point(point)
        vertices.append([round(x, 3), round(y, 3)])

    shape = {
        "ty": "sh",
        "nm": name,
        "ks": {
            "a": 0,
            "k": {
                "i": [[0.0, 0.0] for _ in vertices],
                "o": [[0.0, 0.0] for _ in vertices],
                "v": vertices,
                "c": True,
            },
        },
    }
    fill = {
        "ty": "fl",
        "nm": name + "-fill",
        "c": {"a": 0, "k": rgb(piece["colour"])},
        "o": {"a": 0, "k": 100},
        "r": 1,
    }
    group_transform = {
        "ty": "tr",
        "p": {"a": 0, "k": [0.0, 0.0]},
        "a": {"a": 0, "k": [0.0, 0.0]},
        "s": {"a": 0, "k": [100.0, 100.0]},
        "r": {"a": 0, "k": 0.0},
        "o": {"a": 0, "k": 100.0},
        "sk": {"a": 0, "k": 0.0},
        "sa": {"a": 0, "k": 0.0},
    }
    group = {
        "ty": "gr",
        "it": [shape, fill, group_transform],
        "nm": name,
        "np": 3,
        "cix": 2,
        "bm": 0,
        "ix": 1,
        "hd": False,
    }

    ease_out = EASE_ARROW_OUT if is_arrow else EASE_PIECES_OUT
    ease_in = EASE_ARROW_IN if is_arrow else EASE_PIECES_IN

    from_point = (
        middle[0] + piece["dx"] * ANIM_SCALE,
        middle[1] + piece["dy"] * ANIM_SCALE,
    )

    transform = {
        "o": {
            "a": 1,
            "k": [
                {"i": ease_in, "o": ease_out, "t": start, "s": [0]},
                {"t": start + length, "s": [100]},
            ],
        },
        "r": {
            "a": 1,
            "k": [
                {"i": ease_in, "o": ease_out, "t": start, "s": [piece["rotate"]]},
                {"t": start + length, "s": [0.0]},
            ],
        },
        "p": {
            "a": 1,
            "k": [
                {
                    "i": ease_in,
                    "o": ease_out,
                    "t": start,
                    "s": [
                        round(from_point[0], 3),
                        round(from_point[1], 3),
                        0.0,
                    ],
                },
                {
                    "t": start + length,
                    "s": [round(middle[0], 3), round(middle[1], 3), 0.0],
                },
            ],
        },
        "a": {"a": 0, "k": [round(middle[0], 3), round(middle[1], 3), 0.0]},
        "s": {"a": 0, "k": [100, 100, 100]},
    }

    return {
        "ddd": 0,
        "ind": 0,
        "ty": 4,
        "nm": name,
        "sr": 1,
        "ks": transform,
        "ao": 0,
        "shapes": [group],
        "ip": 0,
        "op": FRAMES,
        "st": 0,
        "bm": 0,
    }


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


def build_lottie():
    """The intro animation as a Lottie document."""
    # The layers of a Lottie document are drawn from the last one to the
    # first one, therefore the arrow is the first layer of the document: it
    # lies on top of the box.
    order = ["arrow"] + list(PIECE_ORDER)
    layers = []
    for index, name in enumerate(order, start=1):
        layer = lottie_layer(piece_by_name(name))
        layer["ind"] = index
        layers.append(layer)

    document = {
        "v": "5.7.4",
        "fr": FRAME_RATE,
        "ip": 0,
        "op": FRAMES,
        "w": ANIM_W,
        "h": ANIM_H,
        "nm": "Whorrent intro",
        "ddd": 0,
        "assets": [],
        "layers": layers,
        "markers": [],
    }
    return dump_json(document) + "\n"


# ---------------------------------------------------------------------------
# The landing site
# ---------------------------------------------------------------------------


def build_web_module():
    """The mark and the timeline as a module of the landing site."""
    parts = []
    parts.append("// The brand of Whorrent, generated by tools/build_brand.py.")
    parts.append("//")
    parts.append("// The module carries the markup of the mark and the timeline of the")
    parts.append("// intro, so that the page and the Lottie of the Android client are")
    parts.append("// animated by the same plan.")
    parts.append("")
    parts.append("export const BRAND_SURFACE = '{0}';".format(SURFACE))
    parts.append("export const BRAND_ACCENT = '{0}';".format(GREEN))
    parts.append("export const BRAND_SHADED = '{0}';".format(SHADED))
    parts.append("export const BRAND_VIEWBOX = '0 0 {0} {0}';".format(MARK_SIZE))
    parts.append("")
    parts.append("/** The pieces of the mark, in the order of the layers. */")
    parts.append("export const BRAND_PIECES = [")
    for piece in PIECES:
        parts.append(
            "    {{ name: '{0}', colour: '{1}', path: '{2}' }},".format(
                piece["name"],
                piece["colour"],
                path_data([mark_point(p) for p in piece["points"]]),
            )
        )
    parts.append("];")
    parts.append("")
    parts.append("/**")
    parts.append(" * The timeline of the intro: the first frame, the number of frames and")
    parts.append(" * the direction every piece of the mark comes from.")
    parts.append(" */")
    parts.append("export const BRAND_TIMELINE = [")
    for piece in PIECES:
        parts.append(
            "    {{ name: '{0}', start: {1}, length: {2}, x: {3}, y: {4}, rotate: {5} }},".format(
                piece["name"],
                int(piece["start"]),
                int(piece["length"]),
                fmt(piece["dx"]),
                fmt(piece["dy"]),
                fmt(piece["rotate"]),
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
    lottie = build_lottie()
    mark = build_svg()
    return {
        "assets/brand/whorrent-mark.svg": mark,
        "assets/brand/whorrent-logo-intro.json": lottie,
        # The animation is deployed twice: the Android client reads it from
        # its resources, the landing site from its own directory.  Both
        # copies are written from the same bytes, so they cannot drift.
        "android/app/src/main/res/raw/whorrent_logo_intro.json": lottie,
        "web/brand/whorrent-logo-intro.json": lottie,
        # The mark is the icon of the landing site and of the browser tab.
        "web/brand/whorrent-mark.svg": mark,
        "android/app/src/main/res/drawable/ic_launcher_foreground.xml": build_icon_foreground(),
        "android/app/src/main/res/drawable/ic_launcher_background.xml": build_icon_background(),
        "android/app/src/main/res/drawable/ic_launcher_monochrome.xml": build_icon_monochrome(),
        "android/app/src/main/res/mipmap-anydpi/ic_launcher.xml": build_legacy_icon(),
        "android/app/src/main/res/mipmap-anydpi/ic_launcher_round.xml": build_legacy_icon(),
        "android/app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml": build_adaptive_icon(),
        "android/app/src/main/res/mipmap-anydpi-v26/ic_launcher_round.xml": build_adaptive_icon(),
        "web/brand/mark.js": build_web_module(),
    }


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

    preview = build_preview()
    if preview is not None:
        preview.save(os.path.join(ROOT, "assets/brand/whorrent-mark.png"))
        print("wrote assets/brand/whorrent-mark.png")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
