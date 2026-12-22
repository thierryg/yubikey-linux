// SPDX-License-Identifier: MIT
//
// arduino-hsm - parametric 3D-printed case for the Arduino Portenta H7
// (ABX00042) + external user-presence button SW101 (Omron B3F-1000) and a
// light pipe over the on-board RGB LED.
//
// Render:  openscad -o base.stl -D 'part="base"' arduino-hsm-case.scad
//          openscad -o lid.stl  -D 'part="lid"'  arduino-hsm-case.scad
//
// ==========================================================================
// TO VERIFY (TV-07) BEFORE PRINTING. The Portenta H7 datasheet section 7
// (board outline, mounting holes, connector positions) is an image; none of
// the dimensions below could be read from a text source. 66.04 x 25.4 mm is
// a value from memory (docs/research/hardware-facts.md section 6). Measure
// YOUR board with calipers and edit the "Board" and "Positions" sections:
//   - board length / width / PCB thickness
//   - tallest component on top (USB-C receptacle) and on the bottom
//     (high-density connectors J1/J2)
//   - USB-C centre position and height, RGB LED position, reset button
//     position
// Button hole and actuator values are for a B3F-1000 (6 x 6 mm body,
// "4.3 mm actuator" per the DigiKey listing); check them against the Omron
// datasheet (TV-04 covers the leg pairing).
// ==========================================================================

/* [Part] */
part = "both";            // "base", "lid" or "both" (side by side)

/* [Board - TO VERIFY TV-07] */
board_l   = 66.04;        // along the USB-C axis (mm)            TO VERIFY
board_w   = 25.4;         // (mm)                                 TO VERIFY
board_t   = 1.6;          // PCB thickness (mm)                   TO VERIFY
top_h     = 4.0;          // tallest top-side part incl. USB-C    TO VERIFY
bottom_h  = 3.0;          // tallest bottom-side part (HD conn.)  TO VERIFY

/* [Positions - TO VERIFY TV-07] */
// Origin: board corner at the USB-C end, x along board_l, y along board_w.
usb_y      = board_w / 2; // USB-C centre across the board         TO VERIFY
usb_z_top  = 1.6;         // USB-C centre height above PCB top     TO VERIFY
led_x      = 10.0;        // RGB LED centre                        TO VERIFY
led_y      = 6.0;         //                                       TO VERIFY
reset_x    = 20.0;        // reset button centre (side switch?)    TO VERIFY
reset_y    = 2.0;         //                                       TO VERIFY
reset_hole = true;        // pin hole to double-tap reset (bootloader)

/* [Case] */
wall      = 2.0;
floor_t   = 1.6;
lid_t     = 1.6;
clear     = 0.5;          // gap around the board
lip_h     = 2.0;          // lid lip that slides inside the base
lip_gap   = 0.25;         // printing tolerance for the lip
bay_l     = 14.0;         // extra length for the button bay (far end)

/* [USB-C opening] */
usb_open_w = 12.5;        // fits most cable plug overmolds        TO VERIFY
usb_open_h = 7.0;

/* [Button SW101 - B3F-1000] */
sw_body    = 6.0;         // body 6 x 6 mm                          TO VERIFY
sw_total_h = 4.3;         // body + actuator height                 TO VERIFY
sw_hole_d  = 4.0;         // lid hole for the actuator              TO VERIFY
sw_proud   = 0.8;         // actuator above the lid surface

/* [Light pipe] */
pipe_d     = 3.0;         // hole for a 3 mm light pipe or clear rod
pipe_wall  = 1.0;
pipe_gap   = 1.0;         // air gap above the PCB top (LED height TO VERIFY)

$fn = 48;

// ---- derived ------------------------------------------------------------
inner_l = board_l + 2 * clear + bay_l;
inner_w = board_w + 2 * clear;
pcb_z   = floor_t + bottom_h;              // PCB bottom face height
inner_h = bottom_h + board_t + top_h + 1.0;
outer_l = inner_l + 2 * wall;
outer_w = inner_w + 2 * wall;
outer_h = floor_t + inner_h;               // base height (lid on top)

// board origin inside the case
bx = wall + clear;
by = wall + clear;

// button bay centre (beyond the far board edge)
sw_x = bx + board_l + clear + bay_l / 2;
sw_y = outer_w / 2;
sw_pedestal = outer_h - floor_t - sw_total_h + sw_proud;   // from floor

module rounded_box(l, w, h, r = 1.5) {
    hull() for (x = [r, l - r], y = [r, w - r])
        translate([x, y, 0]) cylinder(r = r, h = h);
}

module base() {
    difference() {
        rounded_box(outer_l, outer_w, outer_h);
        // cavity
        translate([wall, wall, floor_t]) cube([inner_l, inner_w, inner_h + 1]);
        // USB-C opening at x = 0
        translate([-1, by + usb_y - usb_open_w / 2,
                   pcb_z + board_t + usb_z_top - usb_open_h / 2])
            cube([wall + 2, usb_open_w, usb_open_h]);
        // reset pin hole in the side wall (y = 0)
        if (reset_hole)
            translate([bx + reset_x, -1, pcb_z + board_t + 1.0])
                rotate([-90, 0, 0]) cylinder(d = 1.8, h = wall + 2);
    }
    // ledges along the long sides: the PCB rests on them (keep clear of
    // the bottom connectors: ledge only 1 mm wide)
    for (y = [wall, wall + inner_w - 1.0])
        translate([bx + 2, y, floor_t]) cube([board_l - 4, 1.0, bottom_h]);
    // end stop at the far end of the board (holds it against the USB wall)
    translate([bx + board_l, wall, floor_t])
        cube([clear + 1.0, inner_w, bottom_h + board_t + 1.0]);
    // button pedestal + 6x6 pocket
    translate([sw_x - (sw_body + 3) / 2, sw_y - (sw_body + 3) / 2, floor_t])
        difference() {
            cube([sw_body + 3, sw_body + 3, sw_pedestal]);
            translate([1.5 - 0.15, 1.5 - 0.15, sw_pedestal - 1.5])
                cube([sw_body + 0.3, sw_body + 0.3, 2]);
            // wire channel towards the board edge pads
            translate([-1, (sw_body + 3) / 2 - 1.5, sw_pedestal - 1.5])
                cube([sw_body + 5, 3, 2]);
        }
}

module lid() {
    difference() {
        union() {
            rounded_box(outer_l, outer_w, lid_t);
            // lip
            translate([wall + lip_gap, wall + lip_gap, lid_t])
                difference() {
                    cube([inner_l - 2 * lip_gap, inner_w - 2 * lip_gap, lip_h]);
                    translate([1.2, 1.2, -1])
                        cube([inner_l - 2 * lip_gap - 2.4, inner_w - 2 * lip_gap - 2.4, lip_h + 2]);
                }
            // light-pipe tube down to just above the LED (lid printed upside down)
            translate([outer_l - (bx + led_x), by + led_y, lid_t])
                cylinder(d = pipe_d + 2 * pipe_wall,
                         h = inner_h - (bottom_h + board_t) - pipe_gap);
        }
        // button hole (mirrored in x because the lid is printed flipped)
        translate([outer_l - sw_x, sw_y, -1]) cylinder(d = sw_hole_d, h = lid_t + 2);
        // light pipe hole
        translate([outer_l - (bx + led_x), by + led_y, -1])
            cylinder(d = pipe_d, h = inner_h + lid_t + 2);
        // USB side notch so the lip clears the USB opening
        translate([outer_l - wall - 2, by + usb_y - usb_open_w / 2, lid_t - 0.01])
            cube([wall + 3, usb_open_w, lip_h + 1]);
    }
}

if (part == "base") base();
else if (part == "lid") lid();
else {
    base();
    translate([0, outer_w + 8, 0]) lid();
}

echo(str("outer size (mm): ", outer_l, " x ", outer_w, " x ", outer_h + lid_t));
