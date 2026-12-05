"""Key files of points of small order on Jubjub, derived here from the curve equation alone.

Prints one line for each point, as `name hex`, where hex is the 64 bytes of a key file: x then y,
each 32 bytes big-endian. The program that installs a key shares no code with this derivation.

The curve over the field of order r, the scalar field of BLS12-381, is
-x^2 + y^2 = 1 + d x^2 y^2 with d = -10240/10241, and (0, 1) is its identity. The point (0, -1)
has order two. A point (x, 0) needs x^2 = -1, which has two roots because r = 1 mod 4; each has
order four. Each point is checked against the curve equation and against its order with the
group law before it is printed.
"""

R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
D = (-10240 * pow(10241, -1, R)) % R


def on_curve(point):
    x, y = point
    return (-x * x + y * y - 1 - D * x * x * y * y) % R == 0


def add(p, q):
    (x1, y1), (x2, y2) = p, q
    shared = D * x1 * x2 * y1 * y2
    x3 = (x1 * y2 + y1 * x2) * pow(1 + shared, -1, R) % R
    y3 = (y1 * y2 + x1 * x2) * pow(1 - shared, -1, R) % R
    return (x3, y3)


IDENTITY = (0, 1)


def order(point):
    current, count = point, 1
    while current != IDENTITY:
        current, count = add(current, point), count + 1
        if count > 8:
            raise SystemExit(f"{point} has no order of at most eight")
    return count


def square_root_of_minus_one():
    for base in range(2, 100):
        root = pow(base, (R - 1) // 4, R)
        if root * root % R == R - 1:
            return root
    raise SystemExit("no square root of minus one found")


def word(value):
    return value.to_bytes(32, "big").hex()


root = square_root_of_minus_one()
points = [("order-two", (0, R - 1), 2), ("order-four", (root, 0), 4), ("order-four-other", (R - root, 0), 4)]
for name, point, expected in points:
    if not on_curve(point) or order(point) != expected:
        raise SystemExit(f"{name} is not a point of order {expected}")
    print(name, word(point[0]) + word(point[1]))
