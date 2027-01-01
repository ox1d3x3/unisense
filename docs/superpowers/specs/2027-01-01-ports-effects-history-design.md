# Four releases: ports, effects, history, speed (from 2027-01-01)

He asked: "when user select on ports it will glow the ports", advanced features inspired by UniFi OS, an audit,
smooth animations, and "each of the settings that may impact on low-end hardware can be disable from the settings".
One release after another; each is published before the next is pushed.

Every feature: no setup, no new work for the router unless it can be switched off, provable in the harness.

1. **1.63.0 Ports and effects.** `markPop()` decides what glows (classes only). `UniSense.fx` in theme.js: level
   full/light/off, `calm()`, `every(ms)`; event `unisense:fx`. Names like `*` are no names (`hostOf()`).
2. **1.64.0 Port history.** A sample a minute of each port's state, speed, errors; kept a week; a timeline in the
   port's card; can be switched off.
3. **1.65.0 Spotlight and a device's story.** One device's whole path lit, and its last 24 hours.
4. **1.66.0 Audit and speed.** About 200 devices on a slowed-down browser, before and after.
