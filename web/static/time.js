// Show <time datetime="RFC3339"> elements in the browser's local time, in the
// same short form the server renders ("30.11. 23:48", with the year when the
// time is more than a year away). <time class="ago"> shows a relative age
// ("5m ago") instead. The full UTC time stays in the title: the server puts
// it on the inner <span class="ts">; a <time> without one gets it here.
// Without JavaScript the server's UTC text stays.
(function () {
  'use strict';

  var MIN = 60000, HOUR = 3600000, DAY = 86400000;

  function two(n) { return n < 10 ? '0' + n : String(n); }

  function short(t, now) {
    var far = new Date(now);
    far.setFullYear(far.getFullYear() - 1);
    var ahead = new Date(now);
    ahead.setFullYear(ahead.getFullYear() + 1);
    var withYear = t < far || t > ahead;
    return two(t.getDate()) + '.' + two(t.getMonth() + 1) + '.' + (withYear ? t.getFullYear() : '') +
      ' ' + two(t.getHours()) + ':' + two(t.getMinutes());
  }

  function ago(ms) {
    var abs = Math.abs(ms);
    if (abs < MIN) return 'just now';
    var n = abs < HOUR ? Math.floor(abs / MIN) + 'm' : abs < DAY ? Math.floor(abs / HOUR) + 'h' : Math.floor(abs / DAY) + 'd';
    return ms < 0 ? 'in ' + n : n + ' ago';
  }

  function fullUTC(t) {
    return t.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
  }

  function render() {
    var now = Date.now();
    var els = document.querySelectorAll('time[datetime]');
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      var t = new Date(el.getAttribute('datetime'));
      if (isNaN(t.getTime())) continue;
      var target = el.querySelector('span.ts') || el;
      target.textContent = el.classList.contains('ago') ? ago(now - t.getTime()) : short(t, now);
      if (el.classList.contains('stale')) continue; // keep the server-set title "stale"
      if (!target.title) target.title = fullUTC(t);
    }
  }

  render();
  setInterval(render, 60000);
})();
