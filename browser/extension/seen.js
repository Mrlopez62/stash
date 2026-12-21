// stash: was stash's menu in plain view when you clicked it?
//
// The in-page menu and the save prompt are frames inside a web page. The
// page can't read or script them, but it can cover them, make them
// see-through, or slide them under your pointer, so that a click meant for
// something else lands on stash. The browser can tell us whether a frame is
// really visible (IntersectionObserver's `trackVisibility`), and this file
// turns that into one yes or no for each click or key press:
//
// - stash's header, and the thing you picked, were fully shown, with nothing
//   over them and no see-through effects, for the last SETTLE ms, and
// - your pointer was over the frame that long (for a click), or the frame
//   had the keyboard that long (for a key).
//
// "No" never blocks anything: the vault then asks for Touch ID, on a prompt
// the page can't touch. A browser that can't tell (Firefox) always gets "no".

(function () {
  "use strict";
  const SETTLE = 500;
  /// "Fully shown", with room for rounding at fractional zoom.
  const WHOLE = 0.95;
  /// How far a still pointer may seem to move, from rounding.
  const ROUNDING = 2;

  /// Watches `always` (the header and the whole body), and anything given to
  /// `watch`. `confirms(element, event)` is the answer for one event.
  function sight(always) {
    const root = document.documentElement;
    /// Since when each element has been in view; missing if it isn't.
    const inView = new Map();
    let observer = null;
    try {
      observer = new IntersectionObserver(note, { threshold: [0, WHOLE, 1], trackVisibility: true, delay: 100 });
      // A browser without visibility tracking ignores the options.
      if (observer.trackVisibility !== true) {
        observer.disconnect();
        observer = null;
      }
    } catch {
      observer = null;
    }

    function note(entries) {
      for (const entry of entries) {
        // The body may run past the window's edge; it only must be uncovered.
        const shown = entry.isVisible === true && (entry.target === document.body || entry.intersectionRatio >= WHOLE);
        if (!shown) inView.delete(entry.target);
        else if (!inView.has(entry.target)) inView.set(entry.target, entry.time);
      }
    }

    function watch(element) {
      observer?.observe(element);
    }

    // When the pointer came to rest over this frame, and where it was.
    let pointer = null;
    let pressedAt = null;
    function moved(event) {
      if (!event.isTrusted) return;
      const { clientX, clientY, screenX, screenY } = event;
      const still = pointer && pointer.screenX === screenX && pointer.screenY === screenY;
      const shifted = still && (Math.abs(pointer.clientX - clientX) > ROUNDING || Math.abs(pointer.clientY - clientY) > ROUNDING);
      // The pointer didn't move but its place in the frame did: the page
      // moved the frame.
      const since = pointer && !shifted ? pointer.since : event.timeStamp;
      pointer = { since, clientX, clientY, screenX, screenY };
    }
    root.addEventListener("mouseenter", moved);
    root.addEventListener("mousemove", moved, true);
    root.addEventListener("mouseleave", () => (pointer = null));
    root.addEventListener("mousedown", (event) => {
      moved(event);
      pressedAt = event.timeStamp;
    }, true);

    let focusedAt = document.hasFocus() ? performance.now() : null;
    window.addEventListener("focus", (event) => (focusedAt = event.timeStamp));
    window.addEventListener("blur", () => (focusedAt = null));

    function confirms(element, event) {
      if (!observer || !event?.isTrusted) return false;
      note(observer.takeRecords());
      // A click made with the keyboard has no click count.
      const mouse = event.type === "click" && event.detail > 0;
      if (event.repeat) return false;
      const at = mouse ? pressedAt : event.timeStamp;
      const settled = (since) => at != null && since != null && at - since >= SETTLE;
      return settled(mouse ? pointer?.since : focusedAt) && [...always, element].every((e) => settled(inView.get(e)));
    }

    always.forEach(watch);
    return { watch, confirms };
  }

  globalThis.__stashSight = sight;
})();
