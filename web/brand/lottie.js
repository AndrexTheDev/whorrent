// A small player for the Lottie animations of the brand.
//
// The landing site plays the very same document as the Android client, so
// the intro of the page and the intro of the application are one and the
// same animation.  The player covers the part of the format that the
// delivered animation uses:
//
//   * shape layers whose shapes are top level items of the layer and not
//     groups, with a path, a fill, an optional stroke and a transform,
//   * shape layers that carry a rectangle instead of a path,
//   * solid layers, which are the background of the animation,
//   * cubic bezier paths with an in and an out tangent per vertex,
//   * keyframes that carry the value at the beginning and the value at the
//     end of the segment.
//
// It has no dependency, therefore the site stays a plain bundle of files.

const SVG_NAMESPACE = 'http://www.w3.org/2000/svg';

/**
 * The coordinate of a cubic bezier with the points (0,0), (p1,p2) and
 * (1,1) at the parameter t.
 */
function bezier(t, p1, p2) {
    const rest = 1 - t;
    return 3 * rest * rest * t * p1 + 3 * rest * t * t * p2 + t * t * t;
}

/**
 * The easing of a keyframe.
 *
 * The tangent out of the first keyframe is (x1, y1), the tangent into the
 * second one is (x2, y2).  The curve is followed by a bisection, because
 * the parameter of the curve is not the progress of the animation.
 */
export function easing(x1, y1, x2, y2) {
    if (x1 === y1 && x2 === y2) {
        return (progress) => progress;
    }
    return (progress) => {
        let low = 0;
        let high = 1;
        let t = progress;
        for (let step = 0; step < 24; step += 1) {
            t = (low + high) / 2;
            if (bezier(t, x1, x2) < progress) {
                low = t;
            } else {
                high = t;
            }
        }
        return bezier(t, y1, y2);
    };
}

/**
 * A number of a tangent of a keyframe.
 *
 * A tangent is written either as a number or as a list of numbers, the
 * first one is the value of the tangent.
 */
function tangentValue(tangent, fallback) {
    if (tangent === undefined || tangent === null) {
        return fallback;
    }
    if (Array.isArray(tangent)) {
        return tangent.length > 0 ? tangent[0] : fallback;
    }
    return tangent;
}

/**
 * The easing between two keyframes.
 *
 * The tangent out of the first keyframe belongs to it, the tangent into the
 * second one belongs to the second one.
 */
function easingBetween(from, to) {
    const out = (from && from.o) || {};
    const into = (to && to.i) || {};
    return easing(
        tangentValue(out.x, 0.33),
        tangentValue(out.y, 0),
        tangentValue(into.x, 0.67),
        tangentValue(into.y, 1)
    );
}

/**
 * The value of a property of the animation at a given frame.
 *
 * A property is either a constant (`a` is zero) or a list of keyframes.
 * The value of a keyframe is interpolated with the easing of the segment.
 * A keyframe that carries an end value (`e`) ends with that value, a
 * keyframe without an end value ends with the value of the next one.
 */
export function propertyAt(property, frame) {
    if (!property) {
        return null;
    }
    if (property.a === 0 || !Array.isArray(property.k)) {
        return property.k;
    }
    const keyframes = property.k;
    if (keyframes.length === 0) {
        return null;
    }
    if (frame <= keyframes[0].t) {
        return keyframes[0].s;
    }
    const last = keyframes[keyframes.length - 1];
    if (frame >= last.t) {
        return last.s;
    }
    for (let index = 0; index < keyframes.length - 1; index += 1) {
        const from = keyframes[index];
        const to = keyframes[index + 1];
        if (frame < from.t || frame > to.t) {
            continue;
        }
        const span = to.t - from.t;
        const progress = span <= 0 ? 1 : (frame - from.t) / span;
        const eased = easingBetween(from, to)(progress);
        const start = from.s || [];
        const end = from.e !== undefined ? from.e : (to.s || []);
        return interpolate(start, end, eased);
    }
    return last.s;
}

/**
 * The value between two values of a property.
 *
 * Both values are either numbers or lists of numbers, the list is walked
 * element by element.
 */
function interpolate(start, end, eased) {
    if (typeof start === 'number') {
        const target = typeof end === 'number' ? end : start;
        return start + (target - start) * eased;
    }
    if (!Array.isArray(start)) {
        return start;
    }
    return start.map((value, position) => {
        const target = Array.isArray(end) && end[position] !== undefined
            ? end[position]
            : value;
        return value + (target - value) * eased;
    });
}

/** The first number of a value that may be a list. */
function firstNumber(value, fallback = 0) {
    if (Array.isArray(value)) {
        return value.length > 0 ? Number(value[0]) : fallback;
    }
    if (value === undefined || value === null) {
        return fallback;
    }
    return Number(value);
}

/** The first two numbers of a value that may be a list. */
function pairOf(value, fallback = [0, 0]) {
    if (Array.isArray(value)) {
        return [Number(value[0]) || 0, Number(value[1]) || 0];
    }
    if (value === undefined || value === null) {
        return fallback;
    }
    return [Number(value) || 0, 0];
}

/** The value of a static property, the animation is not used. */
function staticValue(property, fallback) {
    if (!property) {
        return fallback;
    }
    if (property.a === 0) {
        return property.k;
    }
    const keyframes = property.k || [];
    if (keyframes.length === 0) {
        return fallback;
    }
    const last = keyframes[keyframes.length - 1];
    return last.e !== undefined ? last.e : last.s;
}

/**
 * The data of the path of a shape.
 *
 * The path of a Lottie shape is a list of vertices, a list of tangents
 * that lead into a vertex and a list of tangents that lead out of it.  The
 * tangents are relative to their vertex.
 */
function pathData(vertices, incoming, outgoing, closed) {
    if (!vertices || vertices.length === 0) {
        return '';
    }
    const point = (vertex) => `${round(vertex[0])},${round(vertex[1])}`;
    let data = `M${point(vertices[0])}`;
    const segments = closed ? vertices.length : vertices.length - 1;
    for (let index = 0; index < segments; index += 1) {
        const current = vertices[index];
        const next = vertices[(index + 1) % vertices.length];
        const out = (outgoing && outgoing[index]) || [0, 0];
        const into = (incoming && incoming[(index + 1) % vertices.length]) || [0, 0];
        data += ` C${round(current[0] + out[0])},${round(current[1] + out[1])}`;
        data += ` ${round(next[0] + into[0])},${round(next[1] + into[1])}`;
        data += ` ${point(next)}`;
    }
    if (closed) {
        data += ' Z';
    }
    return data;
}

/** A number of a path, without a useless decimal. */
function round(value) {
    const rounded = Math.round(Number(value) * 1000) / 1000;
    return String(rounded);
}

/**
 * The data of a rounded rectangle.
 *
 * The rectangle of a Lottie shape is described by its middle, its size and
 * the radius of its corners.
 */
function rectangleData(middle, size, radius) {
    const halfWidth = size[0] / 2;
    const halfHeight = size[1] / 2;
    const left = middle[0] - halfWidth;
    const right = middle[0] + halfWidth;
    const top = middle[1] - halfHeight;
    const bottom = middle[1] + halfHeight;
    const corner = Math.max(0, Math.min(radius, halfWidth, halfHeight));
    if (corner <= 0) {
        return `M${round(left)},${round(top)} H${round(right)} `
            + `V${round(bottom)} H${round(left)} Z`;
    }
    return `M${round(left + corner)},${round(top)} `
        + `H${round(right - corner)} A${round(corner)},${round(corner)} 0 0 1 ${round(right)},${round(top + corner)} `
        + `V${round(bottom - corner)} A${round(corner)},${round(corner)} 0 0 1 ${round(right - corner)},${round(bottom)} `
        + `H${round(left + corner)} A${round(corner)},${round(corner)} 0 0 1 ${round(left)},${round(bottom - corner)} `
        + `V${round(top + corner)} A${round(corner)},${round(corner)} 0 0 1 ${round(left + corner)},${round(top)} Z`;
}

/**
 * The data of the outline of a shape item.
 *
 * The item is a path, a rectangle or an ellipse.  The animated shapes are
 * drawn with the shape of their last keyframe, the delivered animation
 * does not move its outlines.
 */
function outlineOf(item) {
    if (item.ty === 'sh') {
        const shape = (item.ks && item.ks.k) || {};
        const vertices = shape.v || [];
        if (vertices.length === 0) {
            return '';
        }
        if (item.ks && item.ks.a === 1) {
            const keyframes = item.ks.k || [];
            const last = keyframes[keyframes.length - 1];
            const value = last && (last.e || last.s);
            if (value) {
                return pathData(value.v || [], value.i || [], value.o || [], value.c);
            }
        }
        return pathData(vertices, shape.i || [], shape.o || [], shape.c);
    }
    if (item.ty === 'rc') {
        const size = pairOf(staticValue(item.s, [0, 0]));
        const middle = pairOf(staticValue(item.p, [0, 0]));
        const radius = firstNumber(staticValue(item.r, 0));
        return rectangleData(middle, size, radius);
    }
    if (item.ty === 'el') {
        const size = pairOf(staticValue(item.s, [0, 0]));
        const middle = pairOf(staticValue(item.p, [0, 0]));
        const left = middle[0] - size[0] / 2;
        const top = middle[1] - size[1] / 2;
        return `M${round(left)},${round(middle[1])} `
            + `A${round(size[0] / 2)},${round(size[1] / 2)} 0 0 1 ${round(left + size[0])},${round(middle[1])} `
            + `A${round(size[0] / 2)},${round(size[1] / 2)} 0 0 1 ${round(left)},${round(middle[1])} Z`;
    }
    return '';
}

/** The colour of a fill or of a stroke as the components of a colour. */
function colourOf(property, frame) {
    const colour = propertyAt(property, frame);
    if (!Array.isArray(colour) || colour.length < 3) {
        return null;
    }
    const channel = (value) => Math.round(Math.max(0, Math.min(1, value)) * 255);
    return `rgb(${channel(colour[0])}, ${channel(colour[1])}, ${channel(colour[2])})`;
}

/** The opacity of a fill or of a stroke, as a number between zero and one. */
function opacityOf(property, frame) {
    const value = propertyAt(property, frame);
    const number = Array.isArray(value) ? firstNumber(value) : Number(value);
    if (!Number.isFinite(number)) {
        return 1;
    }
    return Math.max(0, Math.min(1, number / 100));
}

/**
 * The groups of shapes of a layer.
 *
 * A group is either written as a group (`gr`) or as a run of items that
 * belong together.  The items of a group carry its own transformation.
 */
function groupsOf(layer) {
    const groups = [];
    let open = null;
    for (const item of layer.shapes || []) {
        if (item.ty === 'gr') {
            groups.push({ items: item.it || [] });
            open = null;
            continue;
        }
        if (!open) {
            open = { items: [] };
            groups.push(open);
        }
        open.items.push(item);
    }
    return groups;
}

/**
 * A player for one Lottie document.
 *
 * The player draws the document into an SVG element of the page and moves
 * it with the frames of the animation.  It never keeps the page hostage:
 * when the animation cannot be played, `onComplete` is called right away.
 */
export class LottiePlayer {
    constructor(container, animation, options = {}) {
        this.container = container;
        this.animation = animation;
        this.onComplete = options.onComplete || (() => {});
        this.frame = 0;
        this.running = false;
        this.startedAt = 0;
        this.handle = null;
        this.layers = [];
        // The colours and the transformations that move with the frames.
        this.fills = [];
        this.strokes = [];
        this.transforms = [];

        this.svg = document.createElementNS(SVG_NAMESPACE, 'svg');
        this.svg.setAttribute('viewBox', `0 0 ${animation.w} ${animation.h}`);
        this.svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
        this.svg.setAttribute('role', 'img');
        this.svg.setAttribute('aria-hidden', 'true');
        this.svg.setAttribute('class', 'lottie');

        // The layers of a Lottie document are drawn from the last one to
        // the first one, therefore they are appended in the reverse order.
        const layers = (animation.layers || []).slice().reverse();
        for (const layer of layers) {
            const group = document.createElementNS(SVG_NAMESPACE, 'g');
            // The name of the layer is kept in the page, so that the
            // animation can be inspected and tested.
            group.setAttribute('data-layer', layer.nm || 'layer');
            group.setAttribute('data-layer-type', String(layer.ty));

            if (layer.ty === 1) {
                this.buildSolidLayer(layer, group);
            } else if (layer.ty === 4) {
                this.buildShapeLayer(layer, group);
            } else {
                // A layer the player does not understand is left out, it
                // must not take the whole animation down.
                continue;
            }

            this.svg.appendChild(group);
            this.layers.push({ layer, group });
        }
        this.container.appendChild(this.svg);
        this.render(0);
    }

    /** Builds a solid layer, which is a plain rectangle of a colour. */
    buildSolidLayer(layer, group) {
        const width = Number(layer.sw) || this.animation.w || 0;
        const height = Number(layer.sh) || this.animation.h || 0;
        const rect = document.createElementNS(SVG_NAMESPACE, 'rect');
        rect.setAttribute('x', String(-width / 2));
        rect.setAttribute('y', String(-height / 2));
        rect.setAttribute('width', String(width));
        rect.setAttribute('height', String(height));
        rect.setAttribute('fill', layer.sc || '#000000');
        group.appendChild(rect);
    }

    /** Builds a shape layer and everything it carries. */
    buildShapeLayer(layer, group) {
        for (const shapeGroup of groupsOf(layer)) {
            const items = shapeGroup.items;
            const transform = items.find((item) => item.ty === 'tr') || null;
            const fill = items.find((item) => item.ty === 'fl') || null;
            const stroke = items.find((item) => item.ty === 'st') || null;

            const groupElement = document.createElementNS(SVG_NAMESPACE, 'g');
            groupElement.setAttribute('data-shape-group', 'true');

            for (const item of items) {
                const outline = outlineOf(item);
                if (!outline) {
                    continue;
                }
                const path = document.createElementNS(SVG_NAMESPACE, 'path');
                path.setAttribute('d', outline);
                path.setAttribute('fill', fill ? 'rgb(0, 0, 0)' : 'none');
                path.setAttribute('stroke', stroke ? 'rgb(0, 0, 0)' : 'none');
                if (fill && fill.r === 2) {
                    path.setAttribute('fill-rule', 'evenodd');
                }
                if (stroke) {
                    path.setAttribute('stroke-width', String(firstNumber(staticValue(stroke.w, 1), 1)));
                    if (stroke.lc === 1) {
                        path.setAttribute('stroke-linecap', 'round');
                    } else if (stroke.lc === 2) {
                        path.setAttribute('stroke-linecap', 'square');
                    }
                    if (stroke.lj === 1) {
                        path.setAttribute('stroke-linejoin', 'miter');
                    } else if (stroke.lj === 2) {
                        path.setAttribute('stroke-linejoin', 'round');
                    } else if (stroke.lj === 3) {
                        path.setAttribute('stroke-linejoin', 'bevel');
                    }
                }
                groupElement.appendChild(path);
                if (fill) {
                    this.fills.push({ element: path, fill });
                }
                if (stroke) {
                    this.strokes.push({ element: path, stroke });
                }
            }

            group.appendChild(groupElement);
            if (transform) {
                this.transforms.push({ element: groupElement, transform });
            }
        }
    }

    /** The number of frames of the animation. */
    get length() {
        const end = this.animation.op === undefined ? 0 : this.animation.op;
        const start = this.animation.ip === undefined ? 0 : this.animation.ip;
        return Math.max(0, end - start);
    }

    /** Draws the document at a given frame. */
    render(frame) {
        this.frame = frame;
        for (const entry of this.layers) {
            const transform = entry.layer.ks || {};
            const position = propertyAt(transform.p, frame) || [0, 0, 0];
            const anchor = propertyAt(transform.a, frame) || [0, 0, 0];
            const rotation = propertyAt(transform.r, frame);
            const scale = propertyAt(transform.s, frame) || [100, 100, 100];
            const opacity = propertyAt(transform.o, frame);
            const angle = firstNumber(rotation);
            const parts = [
                `translate(${round(position[0])} ${round(position[1])})`,
                `rotate(${round(angle)})`,
                `scale(${round(firstNumber(scale, 100) / 100)} ${round(firstNumber(scale, 100) / 100)})`,
                `translate(${round(-anchor[0])} ${round(-anchor[1])})`,
            ];
            entry.group.setAttribute('transform', parts.join(' '));
            const alpha = Array.isArray(opacity) ? firstNumber(opacity) : Number(opacity);
            entry.group.setAttribute(
                'opacity',
                String(Number.isFinite(alpha) ? Math.max(0, Math.min(1, alpha / 100)) : 1)
            );
        }

        for (const entry of this.transforms) {
            const transform = entry.transform;
            const position = propertyAt(transform.p, this.frame) || [0, 0];
            const anchor = propertyAt(transform.a, this.frame) || [0, 0];
            const rotation = propertyAt(transform.r, this.frame);
            const scale = propertyAt(transform.s, this.frame) || [100, 100];
            const opacity = propertyAt(transform.o, this.frame);
            const angle = firstNumber(rotation);
            const parts = [
                `translate(${round(position[0])} ${round(position[1])})`,
                `rotate(${round(angle)})`,
                `scale(${round(firstNumber(scale, 100) / 100)} ${round(firstNumber(scale, 100) / 100)})`,
                `translate(${round(-anchor[0])} ${round(-anchor[1])})`,
            ];
            entry.element.setAttribute('transform', parts.join(' '));
            const alpha = Array.isArray(opacity) ? firstNumber(opacity) : Number(opacity);
            entry.element.setAttribute(
                'opacity',
                String(Number.isFinite(alpha) ? Math.max(0, Math.min(1, alpha / 100)) : 1)
            );
        }

        for (const entry of this.fills) {
            const colour = colourOf(entry.fill.c, this.frame);
            if (colour) {
                entry.element.setAttribute('fill', colour);
            }
            entry.element.setAttribute('fill-opacity', String(opacityOf(entry.fill.o, this.frame)));
        }

        for (const entry of this.strokes) {
            const colour = colourOf(entry.stroke.c, this.frame);
            if (colour) {
                entry.element.setAttribute('stroke', colour);
            }
            entry.element.setAttribute('stroke-opacity', String(opacityOf(entry.stroke.o, this.frame)));
        }
    }

    /** Starts the animation. */
    play() {
        if (this.running) {
            return;
        }
        this.running = true;
        this.startedAt = 0;
        const step = (now) => {
            if (this.startedAt === 0) {
                this.startedAt = now;
            }
            const rate = this.animation.fr || 24;
            const elapsed = ((now - this.startedAt) / 1000) * rate;
            if (elapsed >= this.length) {
                this.render(this.length);
                this.running = false;
                this.handle = null;
                this.onComplete();
                return;
            }
            this.render(elapsed);
            this.handle = requestAnimationFrame(step);
        };
        this.handle = requestAnimationFrame(step);
    }

    /** Stops the animation and leaves the last frame on the screen. */
    stop() {
        if (this.handle !== null) {
            cancelAnimationFrame(this.handle);
            this.handle = null;
        }
        this.running = false;
    }

    /** Removes the animation from the page. */
    destroy() {
        this.stop();
        if (this.svg.parentNode) {
            this.svg.parentNode.removeChild(this.svg);
        }
    }
}

export default LottiePlayer;
