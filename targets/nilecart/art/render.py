"""Models and renders the NileCart product pictures with Blender (pip install bpy, Python 3.13).

    python render.py OUT_DIR [P-1 P-2 ... hero]

Everything is modelled here from primitives, so the shop ships no third-party photos.
Products render on a transparent ground with a caught shadow; the page supplies the backdrop colour.
Set QUICK=1 for a fast preview.
"""
import math
import os
import sys

import bpy
from mathutils import Vector

QUICK = bool(os.getenv("QUICK"))
R = math.radians


def lin(hexcol):
    c = [int(hexcol[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    return [x / 12.92 if x <= .04045 else ((x + .055) / 1.055) ** 2.4 for x in c] + [1]


def mat(hexcol, rough=.42, metal=0, coat=0, emit=0, trans=0):
    m = bpy.data.materials.new("m")
    m.use_nodes = True
    b = m.node_tree.nodes["Principled BSDF"]
    b.inputs["Base Color"].default_value = lin(hexcol)
    b.inputs["Roughness"].default_value = rough
    b.inputs["Metallic"].default_value = metal
    b.inputs["Coat Weight"].default_value = coat
    b.inputs["Transmission Weight"].default_value = trans
    if emit:
        b.inputs["Emission Color"].default_value = lin(hexcol)
        b.inputs["Emission Strength"].default_value = emit
    return m


class Group:
    """Collects the parts of one product under an empty, so the hero can place it."""

    def __init__(self):
        self.root = bpy.data.objects.new("root", None)
        bpy.context.collection.objects.link(self.root)

    def add(self, o, m, smooth=True):
        o.data.materials.append(m)
        if smooth and o.type == "MESH":
            for p in o.data.polygons:
                p.use_smooth = True
        o.parent = self.root
        return o

    def box(self, size, loc, m, r=.04, rot=(0, 0, 0), seg=5):
        bpy.ops.mesh.primitive_cube_add(size=1, location=loc, rotation=rot)
        o = bpy.context.object
        o.scale = size
        bpy.ops.object.transform_apply(location=False, rotation=False, scale=True)
        b = o.modifiers.new("b", "BEVEL")
        b.width, b.segments, b.limit_method = r, seg, "NONE"
        return self.add(o, m)

    def slab(self, w, d, h, corner, loc, m, rot=(0, 0, 0), edge=.03):
        """Rounded-rectangle plate: large corner radius in plan, small edge radius."""
        n, pts = 14, []
        for cx, cy, a0 in ((1, 1, 0), (-1, 1, 90), (-1, -1, 180), (1, -1, 270)):
            for i in range(n + 1):
                a = R(a0 + 90 * i / n)
                pts.append((cx * (w / 2 - corner) + corner * math.cos(a),
                            cy * (d / 2 - corner) + corner * math.sin(a)))
        k = len(pts)
        me = bpy.data.meshes.new("slab")
        me.from_pydata([(x, y, z) for z in (-h / 2, h / 2) for x, y in pts], [],
                       [list(range(k))[::-1], [k + i for i in range(k)]]
                       + [(i, (i + 1) % k, k + (i + 1) % k, k + i) for i in range(k)])
        o = bpy.data.objects.new("slab", me)
        bpy.context.collection.objects.link(o)
        o.location, o.rotation_euler = loc, rot
        b = o.modifiers.new("b", "BEVEL")
        b.width, b.segments, b.angle_limit = edge, 5, R(50)
        self.add(o, m)
        return o

    def lathe(self, prof, loc, m, rot=(0, 0, 0), scale=(1, 1, 1), n=128):
        vs, fs, k = [], [], len(prof)
        for i in range(n):
            a = 2 * math.pi * i / n
            vs += [(r * math.cos(a), r * math.sin(a), z) for r, z in prof]
        for i in range(n):
            j = (i + 1) % n
            fs += [(i * k + q, j * k + q, j * k + q + 1, i * k + q + 1) for q in range(k - 1)]
        me = bpy.data.meshes.new("lathe")
        me.from_pydata(vs, [], fs)
        o = bpy.data.objects.new("lathe", me)
        bpy.context.collection.objects.link(o)
        o.location, o.rotation_euler, o.scale = loc, rot, scale
        self.add(o, m)
        o.modifiers.new("e", "EDGE_SPLIT").split_angle = R(50)
        return o

    def puck(self, r, h, loc, m, rot=(0, 0, 0), e=.04, scale=(1, 1, 1)):
        arc = [(r - e + e * math.sin(R(t)), h / 2 - e + e * math.cos(R(t))) for t in range(0, 91, 15)]
        return self.lathe([(0.0001, h / 2)] + arc + [(x, -z) for x, z in arc[::-1]] + [(0.0001, -h / 2)],
                          loc, m, rot, scale)

    def torus(self, r1, r2, loc, m, rot=(0, 0, 0), scale=(1, 1, 1)):
        bpy.ops.mesh.primitive_torus_add(major_radius=r1, minor_radius=r2, location=loc, rotation=rot,
                                         major_segments=128, minor_segments=32)
        bpy.context.object.scale = scale
        return self.add(bpy.context.object, m)

    def ball(self, r, loc, m, scale=(1, 1, 1), rot=(0, 0, 0)):
        bpy.ops.mesh.primitive_uv_sphere_add(radius=r, location=loc, rotation=rot, segments=64, ring_count=32)
        bpy.context.object.scale = scale
        return self.add(bpy.context.object, m)

    def tube(self, pts, r, m, flat=None, smooth=True):
        """Round tube through pts, or a flat band when flat=(width, thickness)."""
        cu = bpy.data.curves.new("t", "CURVE")
        cu.dimensions = "3D"
        cu.resolution_u = 24
        sp = cu.splines.new("NURBS" if smooth else "POLY")
        sp.points.add(len(pts) - 1)
        for p, q in zip(sp.points, pts):
            p.co = (*q, 1)
        if smooth:
            sp.order_u, sp.use_endpoint_u = 4, True
        if flat:
            prof = bpy.data.curves.new("p", "CURVE")
            prof.dimensions = "2D"
            s2 = prof.splines.new("POLY")
            n = 40
            s2.points.add(n - 1)
            for i in range(n):  # superellipse = a softly rounded strip
                a = 2 * math.pi * i / n
                c, s = math.cos(a), math.sin(a)
                s2.points[i].co = (flat[0] / 2 * math.copysign(abs(c) ** .4, c),
                                   flat[1] / 2 * math.copysign(abs(s) ** .4, s), 0, 1)
            s2.use_cyclic_u = True
            po = bpy.data.objects.new("p", prof)
            bpy.context.collection.objects.link(po)
            po.hide_render = True
            cu.bevel_mode, cu.bevel_object = "OBJECT", po
        else:
            cu.bevel_depth, cu.bevel_resolution = r, 12
        cu.use_fill_caps = True
        o = bpy.data.objects.new("t", cu)
        bpy.context.collection.objects.link(o)
        return self.add(o, m, smooth=False)


# ------------------------------------------------------------------ products
def headphones():
    g = Group()
    shell, soft, metal = mat("#e5391f", .38, coat=.3), mat("#1b1a1c", .8), mat("#d9d9dc", .25, 1)
    for s in (-1, 1):
        rot = (0, s * R(90) - s * R(7), 0)
        x = s * .98
        g.puck(.6, .3, (x, 0, .72), shell, rot, .11, (1.18, 1, 1))
        g.puck(.42, .03, (x + s * .155, 0, .74), metal, rot, .012, (1.18, 1, 1))
        g.puck(.385, .03, (x + s * .166, 0, .742), shell, rot, .012, (1.18, 1, 1))
        g.torus(.4, .165, (x - s * .2, 0, .7), soft, rot, (1.2, 1, 1))
        g.puck(.42, .04, (x - s * .13, 0, .7), soft, rot, .01, (1.18, 1, 1))
        g.tube([(s * 1.06, 0, 1.2), (s * 1.12, 0, 1.45), (s * 1.12, 0, 1.75), (s * 1.08, 0, 1.95)], .04, metal)
    arc = [(1.1 * math.cos(R(t)), 0, 1.72 + 1.02 * math.sin(R(t))) for t in range(0, 181, 12)]
    g.tube(arc, 0, shell, flat=(.09, .34))
    pad = [(1.0 * math.cos(R(t)), 0, 1.72 + .92 * math.sin(R(t))) for t in range(38, 143, 8)]
    g.tube(pad, 0, soft, flat=(.12, .28))
    return g


def keyboard():
    g = Group()
    case, key, dark = mat("#f1eee6", .4), mat("#fbfaf6", .5), mat("#2a4bd7", .45)
    pop, plate = mat("#ff5a2b", .45), mat("#1d1d20", .6)
    tilt = R(5)
    g.slab(3.5, 1.42, .2, .12, (0, 0, .16), case, (tilt, 0, 0), .05)
    g.slab(3.34, 1.26, .02, .05, (0, 0, .262), plate, (tilt, 0, 0), .005)
    u = .2205
    rows = [[1] * 13 + [2], [1.5] + [1] * 12 + [1.5], [1.75] + [1] * 11 + [2.25],
            [2.25] + [1] * 10 + [2.75], [1.25, 1.25, 1.25, 6.25, 1.25, 1.25, 1.25, 1.25]]
    for ri, row in enumerate(rows):
        x = -7.5 * u
        for ci, w in enumerate(row):
            y = (2 - ri) * u * 1.08
            m = pop if (ri, ci) in ((0, 0), (2, 12)) else dark if (w > 1.01 and w < 5) else key
            z = .36 + y * math.tan(tilt) + (.02 if ri in (0, 4) else 0)
            g.box((w * u - .028, u * 1.02 - .02, .13), (x + w * u / 2, y, z), m, .032, (tilt, 0, 0), 4)
            x += w * u
    return g


def webcam():
    g = Group()
    body, black = mat("#23262b", .35, .3), mat("#08090a", .15, coat=1)
    glass, ring = mat("#0b1440", .04, coat=1), mat("#ff6a2c", .35, .2)
    q = (R(90), 0, 0)
    g.slab(1.9, .62, .56, .3, (0, 0, 1.35), body, q, .1)
    g.puck(.285, .1, (0, -.33, 1.35), ring, q, .02)
    g.puck(.255, .12, (0, -.345, 1.35), black, q, .02)
    g.torus(.17, .012, (0, -.408, 1.35), body, q)
    g.ball(.15, (0, -.36, 1.35), glass, (1, .5, 1))
    g.ball(.03, (-.05, -.432, 1.40), mat("#8fb2ff", .1, emit=1.2), (1, .3, 1))
    g.puck(.026, .02, (.52, -.315, 1.35), mat("#4dff9b", .3, emit=4), q, .005)
    for i in range(5):
        g.puck(.018, .02, (-.72 + i * .06, -.315, 1.35), black, q, .004)
    g.puck(.09, .34, (0, .02, .9), body, e=.02)
    g.ball(.13, (0, .02, .74), body)
    g.puck(.1, .6, (0, .02, .4), body, e=.02)
    g.puck(.58, .12, (0, .02, .06), body, e=.05)
    g.torus(.575, .014, (0, .02, .06), ring)
    return g


def mug(col="#1f7a6d"):
    g = Group()
    glaze, inner, band = mat(col, .25, coat=.6), mat("#f4efe4", .35, coat=.4), mat("#ffb36b", .3, emit=3)
    e = .035
    g.puck(.72, .09, (0, 0, .045), mat("#26241f", .5), e=.035)
    g.torus(.655, .011, (0, 0, .092), band)
    g.lathe([(.0001, .1), (.42, .1), (.49, .13), (.52, .2), (.545, 1.15), (.54, 1.18), (.52, 1.195)], (0, 0, 0), glaze)
    g.lathe([(.52, 1.195), (.50, 1.18), (.495, 1.15), (.47, .25), (.0001, .22)], (0, 0, 0), inner)
    g.puck(.49, .02, (0, 0, 1.03), mat("#3a1c0d", .12, coat=1), e=.005)
    g.torus(.478, e / 3, (0, 0, 1.04), mat("#a8713f", .4))
    g.tube([(.5, 0, .98), (.72, 0, 1.03), (.93, 0, .92), (.93, 0, .55), (.74, 0, .36), (.49, 0, .4)], 0, glaze, flat=(.1, .17))
    return g


def stand():
    g = Group()
    alu, dark = mat("#cfd2d6", .3, 1), mat("#1c1d20", .4, .4)
    w = 1.5
    prof = [(-.85, .04), (.55, .04), (.72, .09), (.74, .2), (.40, 1.02), (.30, 1.08), (.18, 1.06), (-1.02, .62), (-1.09, .63), (-1.12, .74)]
    # sweep the side profile sideways, then give the sheet its thickness
    me = bpy.data.meshes.new("s")
    n = len(prof)
    me.from_pydata([(s * w / 2, y, z) for s in (-1, 1) for y, z in prof], [],
                   [(i, i + 1, n + i + 1, n + i) for i in range(n - 1)])
    o = bpy.data.objects.new("s", me)
    bpy.context.collection.objects.link(o)
    b = o.modifiers.new("b", "BEVEL")
    b.width, b.segments, b.affect = .05, 5, "EDGES"
    s = o.modifiers.new("t", "SOLIDIFY")
    s.thickness, s.offset = .055, 0
    b2 = o.modifiers.new("c", "BEVEL")
    b2.width, b2.segments, b2.angle_limit = .014, 3, R(60)
    g.add(o, alu)
    a = math.atan2(1.06 - .62, .18 + 1.02)
    mid = Vector((0, -.42, .84)) + Vector((0, -math.sin(a), math.cos(a))) * .075
    g.slab(2.35, 1.55, .07, .1, (0, mid.y + .06, mid.z + .022), dark, (a, 0, 0), .02)
    ax = Vector((0, math.cos(a), math.sin(a)))
    up_n = Vector((0, -math.sin(a), math.cos(a)))
    deck = Vector((0, mid.y + .06, mid.z + .022)) + up_n * .037
    key, pad = mat("#3a3c42", .5), mat("#2b2d32", .3, .4)
    for ri in range(5):
        for ci in range(13):
            g.box((.135, .125, .012), deck + ax * (.56 - ri * .15) + Vector(((ci - 6) * .158, 0, 0)), key, .005, (a, 0, 0), 2)
    g.slab(.8, .46, .004, .04, deck - ax * .47, pad, (a, 0, 0), .001)
    back = mid + Vector((0, math.cos(a), math.sin(a))) * .82
    c = back + Vector((0, math.cos(R(73)) * .76, math.sin(R(73)) * .76))
    rot = (R(73), 0, 0)
    g.slab(2.35, 1.52, .05, .1, c, dark, rot, .02)
    nrm = Vector((0, -math.sin(R(73)), math.cos(R(73))))
    g.slab(2.24, 1.4, .006, .06, c + nrm * .027, mat("#ff7a3d", .3, emit=.55), rot, .001)
    # simple wallpaper: a sun over three dunes, cut by the screen
    up = Vector((0, math.cos(R(73)), math.sin(R(73))))
    g.puck(.3, .004, c + nrm * .033 + up * .16 + Vector((.42, 0, 0)), mat("#ffe2a6", .3, emit=.9), rot, .001)
    for i, (col, h) in enumerate((("#d93a34", .62), ("#8f2146", .42), ("#3b1747", .24))):
        g.slab(2.24, h, .003, .03, c + nrm * (.036 + i * .004) - up * (.7 - h / 2), mat(col, .3, emit=.5), rot, .001)
    return g


def earbuds():
    g = Group()
    case, inner, bud, tip = mat("#f3c9c4", .35, coat=.5), mat("#fff4f1", .5), mat("#fbeae7", .22, coat=.8), mat("#c99a94", .7)
    metal = mat("#d8d2cf", .2, 1)
    g.slab(1.55, .72, .72, .35, (0, 0, .38), case, edge=.16)
    g.slab(1.4, .58, .03, .28, (0, 0, .735), inner, edge=.01)
    g.slab(1.55, .72, .3, .35, (0, .52, 1.12), case, (R(100), 0, 0), .13)
    g.slab(1.36, .54, .02, .26, (0, .375, 1.1), inner, (R(100), 0, 0), .008)
    g.puck(.02, .02, (0, -.365, .42), mat("#5dffa8", .3, emit=4), (R(90), 0, 0), .004)
    def one(x, y, z, rot, s):
        e = bpy.data.objects.new("e", None)
        bpy.context.collection.objects.link(e)
        e.location, e.rotation_euler, e.parent = (x, y, z), rot, g.root
        for o in (g.ball(.21, (0, 0, .46), bud, (1, .92, 1)), g.puck(.078, .56, (0, .03, .17), bud, e=.07),
                  g.puck(.08, .03, (0, .03, -.1), metal, e=.01),
                  g.ball(.12, (s * .19, .05, .47), tip, (.9, 1, 1)),
                  g.slab(.035, .15, .012, .017, (0, -.047, .24), tip, (R(90), 0, 0), .003)):
            o.parent = e
    one(-.36, 0, .72, (0, 0, 0), -1)
    one(.36, 0, .72, (0, 0, 0), 1)
    return g


def lamp(col="#f2b51d"):
    g = Group()
    paint, brass = mat(col, .35, coat=.4), mat("#c9a25a", .25, 1)
    g.puck(.62, .11, (0, 0, .055), paint, e=.045)
    g.torus(.36, .008, (0, 0, .112), mat("#fff6df", .5))
    g.tube([(.38, .1, .1), (.38, .1, 1.0), (.38, .1, 1.7), (.36, .1, 2.12), (.12, .06, 2.4), (-.3, 0, 2.42), (-.52, 0, 2.38)], .034, brass)
    g.puck(.07, .1, (.38, .1, .14), brass, e=.02)
    rot = (0, R(-14), 0)
    dome = [(.62 * math.sin(R(t)), .56 * math.cos(R(t))) for t in range(2, 91, 4)]
    g.lathe(dome + [(.62, -.02), (.6, -.02)] + [(.955 * r, .94 * z) for r, z in dome[::-1]], (-.62, 0, 1.86), paint, rot)
    g.puck(.07, .1, (-.76, 0, 2.43), brass, rot, .02)
    g.ball(.2, (-.6, 0, 1.92), mat("#ffe7b8", .4, emit=9))
    return g


def ssd():
    g = Group()
    body, line = mat("#2446d8", .32, .55), mat("#0f1a52", .5)
    metal, cable = mat("#dfe2e6", .22, 1), mat("#ff6a2c", .6)
    lean = (R(72), 0, 0)
    c = Vector((0, 0, .73))
    up, nrm = Vector((0, math.cos(R(72)), math.sin(R(72)))), Vector((0, -math.sin(R(72)), math.cos(R(72))))
    g.slab(1.02, 1.46, .16, .16, c, body, lean, .06)
    for i in range(13):
        g.slab(.86, .028, .012, .012, c + nrm * .08 + up * (.02 + i * .046), line, lean, .003)
    g.slab(.4, .05, .01, .02, c + nrm * .081 - up * .52 - Vector((.2, 0, 0)), metal, lean, .003)
    g.box((.9, .3, .05), (0, .33, .025), metal, .02)
    g.tube([(0, .1, .72), (0, .28, .72), (0, .36, .7), (0, .36, .1)], .02, metal)
    top = c + up * .73
    g.slab(.2, .07, .2, .034, top + up * .08, metal, (R(-18), 0, 0), .01)
    g.slab(.24, .11, .2, .05, top + up * .22, cable, (R(-18), 0, 0), .02)
    p = top + up * .3
    g.tube([p, p + up * .25, (.3, .5, 1.95), (.95, .3, 1.5), (.95, 0, .5), (.95, -.2, .06), (.75, -.75, .045), (.2, -.8, .045), (-.4, -.75, .045), (-.95, -.6, .045)], .038, cable)
    return g


MODELS = {"P-1": headphones, "P-2": keyboard, "P-3": webcam, "P-4": mug,
          "P-5": stand, "P-6": earbuds, "P-7": lamp, "P-8": ssd}
#        camera azimuth, elevation, lens fill (world width), look-at height
VIEW = {"P-1": (32, 12, 3.5, 1.33), "P-2": (-24, 38, 4.1, .12), "P-3": (-26, 12, 2.7, .82),
        "P-4": (-22, 20, 2.45, .6), "P-5": (-32, 16, 3.7, 1.0), "P-6": (-24, 18, 2.45, .72),
        "P-7": (-14, 8, 3.4, 1.22), "P-8": (-26, 16, 2.95, .92)}


# ------------------------------------------------------------------ studio
def reset(w, h, spp, transparent):
    bpy.ops.wm.read_factory_settings(use_empty=True)
    s = bpy.context.scene
    s.render.engine = "CYCLES"
    s.cycles.samples = 24 if QUICK else spp
    s.cycles.use_denoising = True
    s.cycles.max_bounces = 6
    s.render.resolution_x, s.render.resolution_y = w, h
    s.render.resolution_percentage = 40 if QUICK else 100
    s.render.film_transparent = transparent
    s.render.image_settings.file_format = "PNG"
    s.render.image_settings.color_mode = "RGBA" if transparent else "RGB"
    s.view_settings.view_transform = "Standard"
    world = bpy.data.worlds.new("w")
    s.world = world
    world.use_nodes = True
    return s, world.node_tree.nodes["Background"]


def light(kind, loc, target, energy, size, col="#ffffff"):
    d = bpy.data.lights.new("l", kind)
    d.energy, d.color = energy, lin(col)[:3]
    if kind == "AREA":
        d.size = size
    else:
        d.angle = size
    o = bpy.data.objects.new("l", d)
    bpy.context.collection.objects.link(o)
    o.location = loc
    o.rotation_euler = (Vector(target) - Vector(loc)).to_track_quat("-Z", "Y").to_euler()
    return o


def camera(loc, target, lens):
    c = bpy.data.cameras.new("c")
    c.lens = lens
    o = bpy.data.objects.new("c", c)
    bpy.context.collection.objects.link(o)
    o.location = loc
    o.rotation_euler = (Vector(target) - Vector(loc)).to_track_quat("-Z", "Y").to_euler()
    bpy.context.scene.camera = o


def product(pid, out):
    s, bg = reset(960, 960, 72, True)
    bg.inputs[0].default_value, bg.inputs[1].default_value = lin("#f4f6ff"), .55
    MODELS[pid]()
    bpy.ops.mesh.primitive_plane_add(size=60)
    bpy.context.object.is_shadow_catcher = True
    az, el, width, zt = VIEW[pid]
    dist = width * 85 / 36
    t = (0, 0, zt)
    camera((dist * math.sin(R(az)) * math.cos(R(el)), -dist * math.cos(R(az)) * math.cos(R(el)),
            zt + dist * math.sin(R(el))), t, 85)
    light("AREA", (-3.6, -3, 5.2), t, 330, 1.6, "#fff4e6")
    light("AREA", (4.5, -2.5, 2.2), t, 90, 3.5, "#e6eeff")
    light("AREA", (1.5, 4, 3.6), t, 170, 2)
    s.render.filepath = os.path.join(out, pid + ".png")
    bpy.ops.render.render(write_still=True)


def hero(out, phone=False):
    s, bg = reset(*((1200, 1200) if phone else (2400, 1350)), 72, False)
    bg.inputs[0].default_value, bg.inputs[1].default_value = lin("#dfeaff"), .38
    set_ = Group()
    stone = mat("#f3bd2b", .85)
    set_.box((60, .4, 30), (0, 5.4, 8), stone, .01)
    set_.box((60, 40, .4), (0, -10, -.2), stone, .01)
    # a stepped pyramid seen from the front, rising to the right of the headline
    for i, (w, d) in enumerate(((11.4, 6.6), (8.4, 5.0), (5.4, 3.4), (2.6, 1.8))):
        set_.box((w, d, .95), (3.4, 5.2 - d / 2, .475 + .95 * i), stone, .025)
    def put(fn, loc, rot, k):
        g = fn()
        g.root.location, g.root.rotation_euler, g.root.scale = loc, (0, 0, R(rot)), (k, k, k)
    put(headphones, (3.4, 4.2, 3.8), -24, .82)
    put(lambda: lamp("#2446d8"), (5.25, 3.0, 2.85), 14, .84)
    put(mug, (1.7, 2.55, 2.85), 25, .78)
    put(webcam, (6.65, 1.1, 1.9), -16, .82)
    put(stand, (.35, 1.45, 1.9), 22, .72)
    put(earbuds, (3.45, 1.05, 1.9), 10, .82)
    put(keyboard, (5.1, -.75, .95), -12, .92)
    put(ssd, (1.35, -.55, .95), 18, .8)
    light("SUN", (-7, -7, 9.5), (2.6, 2, 0), 2.9, R(1.2), "#fff8ea")
    light("AREA", (12, -8, 6), (3, 2, 1), 160, 6, "#cfe0ff")
    if phone:
        camera((2.2, -17, 5.6), (3.55, 2, 2.45), 84)
    else:
        camera((.6, -17, 5.4), (1.0, 2, 2.55), 45)
    s.render.filepath = os.path.join(out, "hero-phone.png" if phone else "hero.png")
    bpy.ops.render.render(write_still=True)


if __name__ == "__main__":
    dest = os.path.abspath(sys.argv[1])
    os.makedirs(dest, exist_ok=True)
    for name in sys.argv[2:] or [*MODELS, "hero", "hero-phone"]:
        hero(dest, name == "hero-phone") if name.startswith("hero") else product(name, dest)
