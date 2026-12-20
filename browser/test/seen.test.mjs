// Tests for the "was stash's menu in plain view?" check (extension/seen.js),
// run against a fake page: `node --test browser/test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const SOURCE = readFileSync(new URL("../extension/seen.js", import.meta.url), "utf8");

/// A frame of stash's with a header, a body, and one row. `tracks` is
/// whether the browser can report visibility; `focused`, whether the frame
/// starts with the keyboard.
function frame({ tracks = true, focused = false } = {}) {
  const on = {};
  const listen = (type, fn) => (on[type] ??= []).push(fn);
  const [header, body, row] = ["header", "body", "row"].map((name) => ({ name }));
  let report;
  class IntersectionObserver {
    constructor(callback, options) {
      report = callback;
      if (tracks) this.trackVisibility = options.trackVisibility;
    }
    observe() {}
    disconnect() {}
    takeRecords() {
      return [];
    }
  }
  const context = {
    document: { documentElement: { addEventListener: listen }, body, hasFocus: () => focused },
    window: { addEventListener: listen },
    performance: { now: () => 0 },
    IntersectionObserver,
  };
  vm.runInNewContext(SOURCE, context);
  const sight = context.__stashSight([header, body]);
  sight.watch(row);
  const fire = (type, props) => (on[type] || []).forEach((fn) => fn({ type, isTrusted: true, ...props }));
  const at = (x, y) => ({ clientX: x, clientY: y, screenX: x + 500, screenY: y + 500 });
  return {
    header,
    body,
    row,
    see: (element, time, props = {}) => report([{ target: element, time, isVisible: true, intersectionRatio: 1, ...props }]),
    seeAll(time) {
      for (const element of [header, body, row]) this.see(element, time);
    },
    move: (time, x = 50, y = 100, more = {}) => fire("mousemove", { timeStamp: time, ...at(x, y), ...more }),
    leave: (time) => fire("mouseleave", { timeStamp: time }),
    focus: (time) => fire("focus", { timeStamp: time }),
    blur: (time) => fire("blur", { timeStamp: time }),
    click(time, { held = 0, x = 50, y = 100, ...more } = {}) {
      fire("mousedown", { timeStamp: time - held, ...at(x, y) });
      return sight.confirms(row, { type: "click", detail: 1, isTrusted: true, timeStamp: time, ...more });
    },
    enter: (time, more = {}) => sight.confirms(row, { type: "keydown", key: "Enter", isTrusted: true, timeStamp: time, ...more }),
  };
}

test("a click on a menu in plain view is confirmed", () => {
  const f = frame();
  f.seeAll(0);
  f.move(100);
  f.move(700, 60, 120);
  assert.equal(f.click(800), true);
});

test("the menu must have been in view for a while", () => {
  const f = frame();
  f.move(0);
  f.seeAll(600);
  assert.equal(f.click(900), false);
  assert.equal(f.click(1200), true);
});

test("anything covered, see-through, or cut off isn't in view", () => {
  for (const part of ["header", "body", "row"]) {
    const f = frame();
    f.seeAll(0);
    f.move(0);
    f.see(f[part], 900, { isVisible: false });
    assert.equal(f.click(1000), false, `${part} covered`);
    // Shown again: the clock starts over.
    f.see(f[part], 1100);
    assert.equal(f.click(1200), false, `${part} just uncovered`);
    assert.equal(f.click(1700), true, `${part} uncovered a while ago`);
  }
  for (const part of ["header", "row"]) {
    const f = frame();
    f.seeAll(0);
    f.move(0);
    f.see(f[part], 100, { intersectionRatio: 0.5 });
    assert.equal(f.click(1000), false, `${part} cut off`);
  }
});

test("a menu that just arrived under the pointer isn't confirmed", () => {
  const f = frame();
  f.seeAll(0);
  // The first the frame hears of the pointer is the press.
  assert.equal(f.click(5000), false);
  f.leave(6000);
  f.move(7000);
  assert.equal(f.click(7100), false);
});

test("a menu that moves under a still pointer starts the wait over", () => {
  const f = frame();
  f.seeAll(0);
  f.move(0, 50, 20);
  // The same place on the screen, but now over the row.
  f.move(1000, 50, 100, { screenX: 550, screenY: 520 });
  assert.equal(f.click(1100), false);
});

test("holding the button down doesn't count as waiting", () => {
  const f = frame();
  f.seeAll(0);
  assert.equal(f.click(2000, { held: 1000 }), false);
});

test("keys follow the same rules, by when the frame got the keyboard", () => {
  const f = frame();
  f.seeAll(0);
  assert.equal(f.enter(1000), false, "no keyboard focus");
  f.focus(1000);
  assert.equal(f.enter(1100), false, "just focused");
  assert.equal(f.enter(1600, { repeat: true }), false, "a key held down");
  assert.equal(f.enter(1600), true);
  // A keyboard press of a button is a click with no click count.
  assert.equal(f.enter(1600, { type: "click", detail: 0 }), true);
  f.see(f.row, 1700, { isVisible: false });
  assert.equal(f.enter(1800), false, "covered");
  f.see(f.row, 1800);
  f.blur(2000);
  assert.equal(f.enter(3000), false, "lost the keyboard");
});

test("a script's click, or a browser that can't tell, is never confirmed", () => {
  const f = frame();
  f.seeAll(0);
  f.move(0);
  assert.equal(f.click(1000, { isTrusted: false }), false);
  const firefox = frame({ tracks: false, focused: true });
  firefox.seeAll(0);
  firefox.move(0);
  assert.equal(firefox.click(1000), false);
  assert.equal(firefox.enter(1000), false);
});
