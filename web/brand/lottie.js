// A small player for the Lottie animations of the brand.
//
// The landing site plays the very same document as the Android client, so
// the intro of the page and the intro of the application are one and the
// same animation.  The player covers the part of the format that the
// generator writes: shape layers that carry a path, a fill and a
// transformation with keyframes.  It has no dependency, therefore the site
// stays a plain bundle of files.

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
 * The easing between two keyframes.
 *
 * The tangent out of the first keyframe belongs to it, the tangent into the
 * second one belongs to the second one.
 */
function easingBetween(from, to) {
    const out = (from && from.o) || { x: [0.33], y: [0] };
    const into = (to && to.i) || { x: [0.67], y: [1] };
    return easing(out.x[0], out.y[0], into.x[0], into.y[0]);
}

/**
 * The value of a property of a layer at a given frame.
 *
 * A property is either a constant (`a` is zero) or a list of keyframes.
 * The value of a keyframe is interpolated with the easing of the segment.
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
        const end = to.s || [];
        return start.map((value, position) => {
            const target = end[position] === undefined ? value : end[position];
            return value + (target - value) * eased;
        });
    }
    return last.s;
}

/** The data of the path of a shape. */
function shapePath(shape) {
    const path = shape.ks.k;
    if (!path || !Array.isArray(path.v)) {
        return '';
    }
    const points = path.v.map((point) => `${point[0]} ${point[1]}`);
    return `M${points.join(' L')}${path.c ? ' Z' : ''}`;
}

/** The colour of a fill as the components of a colour of the page. */
function fillColour(fill) {
    const colour = fill.c.k;
    if (!Array.isArray(colour)) {
        return '#ffffff';
    }
    const channel = (value) => Math.round(Math.max(0, Math.min(1, value)) * 255);
    return `rgb(${channel(colour[0])}, ${channel(colour[1])}, ${channel(colour[2])})`;
}

/** The pieces of a layer that describe a shape. */
function layerShape(layer) {
    for (const group of layer.shapes || []) {
        const items = group.it || [];
        const path = items.find((item) => item.ty === 'sh');
        const fill = items.find((item) => item.ty === 'fl');
        if (path && fill) {
            return { path, fill };
        }
    }
    return null;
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
            const shape = layerShape(layer);
            if (!shape) {
                continue;
            }
            const group = document.createElementNS(SVG_NAMESPACE, 'g');
            // The name of the layer is kept in the page, so that the
            // animation can be inspected and tested.
            group.setAttribute('data-layer', layer.nm);
            const path = document.createElementNS(SVG_NAMESPACE, 'path');
            path.setAttribute('d', shapePath(shape.path));
            path.setAttribute('fill', fillColour(shape.fill));
            group.appendChild(path);
            this.svg.appendChild(group);
            this.layers.push({ layer, group });
        }
        this.container.appendChild(this.svg);
        this.render(0);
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
            const angle = Array.isArray(rotation) ? rotation[0] : rotation || 0;
            const parts = [
                `translate(${position[0]} ${position[1]})`,
                `rotate(${angle})`,
                `translate(${-anchor[0]} ${-anchor[1]})`,
                `scale(${scale[0] / 100} ${scale[1] / 100})`,
            ];
            entry.group.setAttribute('transform', parts.join(' '));
            entry.group.setAttribute('opacity', Array.isArray(opacity) ? opacity[0] : 1);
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
