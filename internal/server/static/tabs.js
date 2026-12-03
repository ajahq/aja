// Tabs: the shared tab list used by every tabbed page.
//
// Markup:
//   <div class="tabs" role="tablist" aria-label="...">
//     <button type="button" role="tab" id="tabbtn-NAME" aria-controls="tab-NAME"
//             data-tab="NAME">Label<span class="badge" data-tab-count="NAME" hidden></span></button>
//     ...
//   </div>
//   <section role="tabpanel" id="tab-NAME" aria-labelledby="tabbtn-NAME"
//            data-tabpanel="NAME">...</section>
//
// On load the tab named by location.hash (#NAME) is selected if it exists,
// else the first tab. Clicking a tab selects it; Left/Right arrow keys move
// to the previous/next tab and select it; Home/End go to first/last.
// hashchange selects the named tab. Selecting a tab sets aria-selected and
// tabindex on the buttons, shows the matching panel and hides the others,
// and updates the hash with history.replaceState.
//
// window.ajaTabs = { select(name), setCount(name, n) }. setCount writes n
// into the [data-tab-count=NAME] badge and shows it when n > 0.

(function () {
  const state = {
    tabs: [], // buttons, in DOM order
    selected: "",
  };

  function tabName(btn) {
    return btn.getAttribute("data-tab");
  }

  function select(name) {
    if (state.tabs.length === 0) {
      return;
    }
    let idx = -1;
    for (let i = 0; i < state.tabs.length; i++) {
      if (tabName(state.tabs[i]) === name) {
        idx = i;
        break;
      }
    }
    if (idx < 0) {
      idx = 0;
    }
    state.selected = tabName(state.tabs[idx]);
    for (let j = 0; j < state.tabs.length; j++) {
      const on = j === idx;
      const btn = state.tabs[j];
      btn.setAttribute("aria-selected", on ? "true" : "false");
      btn.tabIndex = on ? 0 : -1;
    }
    const panels = document.querySelectorAll("[data-tabpanel]");
    for (let k = 0; k < panels.length; k++) {
      panels[k].hidden = panels[k].getAttribute("data-tabpanel") !== state.selected;
    }
    const hash = "#" + state.selected;
    if (location.hash !== hash) {
      history.replaceState(null, "", hash);
    }
  }

  function setCount(name, n) {
    const badge = document.querySelector('[data-tab-count="' + name + '"]');
    if (!badge) {
      return;
    }
    n = Number(n) || 0;
    if (n > 0) {
      badge.textContent = String(n);
      badge.hidden = false;
    } else {
      badge.hidden = true;
    }
  }

  function initTabs() {
    const lists = document.querySelectorAll('[role="tablist"].tabs');
    for (let l = 0; l < lists.length; l++) {
      const btns = lists[l].querySelectorAll('button[role="tab"]');
      for (let b = 0; b < btns.length; b++) {
        const btn = btns[b];
        btn.addEventListener("click", function () {
          select(tabName(this));
        });
        btn.addEventListener("keydown", function (e) {
          let idx = -1;
          for (let i = 0; i < state.tabs.length; i++) {
            if (state.tabs[i] === this) {
              idx = i;
              break;
            }
          }
          if (idx < 0) {
            return;
          }
          let next = -1;
          if (e.key === "ArrowLeft") {
            next = (idx + state.tabs.length - 1) % state.tabs.length;
          } else if (e.key === "ArrowRight") {
            next = (idx + 1) % state.tabs.length;
          } else if (e.key === "Home") {
            next = 0;
          } else if (e.key === "End") {
            next = state.tabs.length - 1;
          } else {
            return;
          }
          e.preventDefault();
          const target = state.tabs[next];
          target.focus();
          select(tabName(target));
        });
        state.tabs.push(btn);
      }
    }
    if (state.tabs.length === 0) {
      return;
    }
    const hashName = location.hash.replace(/^#/, "");
    let found = false;
    for (let i = 0; i < state.tabs.length; i++) {
      if (tabName(state.tabs[i]) === hashName) {
        found = true;
        break;
      }
    }
    select(found ? hashName : tabName(state.tabs[0]));

    window.addEventListener("hashchange", () => {
      const name = location.hash.replace(/^#/, "");
      for (let i = 0; i < state.tabs.length; i++) {
        if (tabName(state.tabs[i]) === name) {
          select(name);
          return;
        }
      }
    });
  }

  window.ajaTabs = {
    select,
    setCount,
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initTabs);
  } else {
    initTabs();
  }
})();
