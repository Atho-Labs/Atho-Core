ATHO PAYMENT GRAPHICS

Four designs only: payment button, horizontal acceptance sign, round badge
and square sign. Each has matching black and white backgrounds, keeping the
blue Atho logo. Eight versions total, each in five lossless PNG sizes.

Start here: previews/index.html or previews/atho-payment-contact-sheet.png.
The ZIP contains the complete ready-to-use pack.

png/       Ready-to-use checkout buttons, acceptance signs and badges.
svg/       True-vector layouts with outlined lettering and vector logo paths.
logo/      Clean vector master, original reference PNG and eight transparent PNG sizes.
previews/  Visual catalogue; not intended as the payment artwork itself.

Names include the design, black/white background and exact pixel dimensions.
Circular artwork has transparent space outside its circle. Button PNGs have
transparent corners. There are no extra blue, Spanish or transparent-text
merchant variants. Standard logo-only sizes remain available in logo/.

For websites: choose a PNG twice the intended CSS display size when possible.
For example, a 640x160 file can display at 320x80 CSS pixels. Preserve aspect
ratio; do not stretch the logo. The SVG lettering is outlined, so there is no
font dependency. All distributed SVG layouts now contain native vector paths,
not embedded PNGs. Use SVG for sharp edges at any display or print size.
PNG exports are rasterized directly at each final resolution, not enlarged
from smaller exports. Small sizes still have a finite pixel/legibility limit.

Logo-only PNGs: 32, 64, 128, 256, 512, 1024, 2048 and 4096 pixels square.
Buttons: 320x80 through 5120x1280. Horizontal signs: 480x140 through 5760x1680.
Round and square signs: 256x256 through 4096x4096.
The clean vector master follows the source mark's three-piece silhouette,
using a uniform blue fill and removing the old raster's edge noise and bevel.
atho-mark-original.png is retained unchanged as the historical source reference;
it is not a high-resolution production export. Use atho-mark.svg or the new PNGs.

For printing: prefer SVG, or the largest PNG. At 300 dpi, a 5760-pixel
wide sign prints about 19.2 inches wide. These are RGB screen/office-print assets,
not CMYK press files with bleed. Ask a printer to prepare those if required.

These are visual assets, not a payment processor or working payment links.
There are no QR codes, receiving addresses, network endorsements or payment
instructions embedded in them. A merchant must connect their own verified
payment flow. Do not imply that testnet coins are real-value payments.

Repository location: images/atho-logo/ in the Atho Alpha main repository.
build_assets.py recreates the pack using its own logo/atho-mark-master.svg,
fontTools, Playwright and the installed Chrome browser. The source PNG is unchanged.
The pack is self-contained and does not depend on the website checkout.
Generation does not publish files or change the application or protocol.
