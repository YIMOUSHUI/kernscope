#include "flamegraph_svg.hpp"

#include <algorithm>
#include <iomanip>
#include <ostream>
#include <sstream>
#include <string_view>

namespace kernscope {
namespace {

constexpr double graphWidth = 1168;
constexpr unsigned left = 16;
constexpr unsigned rowHeight = 22;

struct Node {
    std::uint64_t weight = 0;
    std::size_t descendants = 0;
    std::map<std::string, Node> children;
};

std::string escape(std::string_view text)
{
    std::string result;
    for (char ch : cleanFrame(text)) {
        switch (ch) {
        case '&': result += "&amp;"; break;
        case '<': result += "&lt;"; break;
        case '>': result += "&gt;"; break;
        case '"': result += "&quot;"; break;
        case '\'': result += "&apos;"; break;
        default: result += ch; break;
        }
    }
    return result;
}

std::size_t indexTree(Node& node, std::size_t& height, std::size_t depth)
{
    height = std::max(height, depth);
    for (auto& entry : node.children)
        node.descendants += 1 + indexTree(entry.second, height, depth + 1);
    return node.descendants;
}

std::string tooltip(std::string_view label, std::uint64_t ns, std::uint64_t total)
{
    std::ostringstream text;
    text << label << " | " << std::fixed << std::setprecision(3)
         << ns / 1e6 << " ms / " << ns / 1e3 << " us | "
         << std::setprecision(2) << (100.0 * ns / total) << '%';
    return escape(text.str());
}

void draw(std::ostream& output, const Node& parent, std::uint64_t total, std::uint64_t start,
          unsigned depth, unsigned bottom, std::size_t& nextId, bool kernel, bool dState)
{
    for (const auto& entry : parent.children) {
        const auto& label = entry.first;
        const auto& child = entry.second;
        const bool isKernel = kernel || label == "[kernel]";
        const bool inD = dState || (depth == 0 && label.size() >= 4 &&
                                   label.compare(label.size() - 4, 4, " [D]") == 0);
        const auto id = nextId++;
        const double x = left + graphWidth * (static_cast<long double>(start) / total);
        const double width = graphWidth * (static_cast<long double>(child.weight) / total);
        const auto y = bottom - depth * rowHeight;
        output << "<g class=\"frame " << (isKernel ? "kernel" : "user") << (inD ? " d-state" : "")
               << "\" data-first=\"" << id << "\" data-last=\"" << id + child.descendants
               << "\" data-depth=\"" << depth << "\" data-start=\"" << start
               << "\" data-weight=\"" << child.weight << "\" data-label=\"" << escape(label)
               << "\"><title>" << tooltip(label, child.weight, total)
               << "</title><rect x=\"" << x << "\" y=\"" << y << "\" width=\"" << width
               << "\" height=\"20\" rx=\"3\"/><text x=\"" << x + 6 << "\" y=\"" << y + 14
               << "\">" << (width > 28 ? escape(label.substr(0, static_cast<std::size_t>((width - 12) / 7))) : "")
               << "</text></g>\n";
        draw(output, child, total, start, depth + 1, bottom, nextId, isKernel, inD);
        start += child.weight;
    }
}

} // namespace

void writeFlamegraphSvg(std::ostream& output, const FoldedStacks& stacks)
{
    Node root;
    for (const auto& entry : stacks) {
        if (entry.first.empty() || !entry.second)
            continue;
        Node* level = &root;
        level->weight += entry.second;
        for (const auto& frame : entry.first) {
            level = &level->children[frame];
            level->weight += entry.second;
        }
    }
    std::size_t depth = 0;
    indexTree(root, depth, 0);
    const auto height = static_cast<unsigned>(std::max<std::size_t>(150, 110 + rowHeight * depth));
    const auto bottom = height - 28;
    output << std::fixed << std::setprecision(8)
           << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
           << "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1200 " << height
           << "\" role=\"img\" data-bottom=\"" << bottom << "\" data-total=\"" << root.weight
           << "\">\n<title>KernScope Off-CPU Flame Graph</title>\n";
    output << R"SVG(<style>
svg { background:#eef7fd; font:13px system-ui,sans-serif; color:#102d42; }
.frame { cursor:pointer; }
.frame rect { fill:#a1e0f1; stroke:#4f9cbe; stroke-width:.45 }
.frame.kernel rect { fill:#5287c7; stroke:#315b96; }
.frame.d-state rect { stroke:#b45f19; stroke-width:1.25; }
.frame:hover rect { stroke:#152c4b; stroke-width:1.6 }
.frame.matched rect { fill:#d5baf9; stroke:#722db2; }
.frame text { pointer-events:none; fill:#102b3f; font-family:monospace; }
.frame.kernel text { fill:#071f35; }
.button { cursor:pointer; fill:#184a72; font-weight:600; text-decoration:underline; }
.caption { fill:#3d607a; }
</style>
<text x="16" y="27" fill="#15344e" font-size="20" font-weight="700">KernScope | Off-CPU</text>
<text id="reset" class="button" x="16" y="52" tabindex="0" role="button">Reset Zoom</text>
<text id="search" class="button" x="122" y="52" tabindex="0" role="button">Search</text>
<text id="matches" class="caption" x="190" y="52"></text>
<text id="detail" class="caption" x="16" y="74">Blue: kernel · Cyan: user · Amber border: D state</text>
)SVG";
    if (root.weight) {
        std::size_t nextId = 0;
        draw(output, root, root.weight, 0, 0, bottom, nextId, false, false);
    } else {
        output << "<text class=\"caption\" x=\"16\" y=\"115\">No completed blocking intervals</text>\n";
    }
    output << R"SVG(<script><![CDATA[
(function () {
  "use strict";
  const svg = document.documentElement;
  const frames = Array.from(svg.querySelectorAll(".frame"));
  const total = Number(svg.dataset.total);
  const bottom = Number(svg.dataset.bottom);
  const detail = document.getElementById("detail");
  const matches = document.getElementById("matches");
  const legend = detail.textContent;
  const describe = (e) => e.dataset.label + " | " +
    (Number(e.dataset.weight) / 1e6).toFixed(3) + " ms / " +
    (Number(e.dataset.weight) / 1e3).toFixed(3) + " us | " +
    (100 * Number(e.dataset.weight) / total).toFixed(2) + "%";
  function zoom(root) {
    if (!total) return;
    const start = root ? Number(root.dataset.start) : 0;
    const span = root ? Number(root.dataset.weight) : total;
    const depth = root ? Number(root.dataset.depth) : 0;
    const first = root ? Number(root.dataset.first) : 0;
    const last = root ? Number(root.dataset.last) : Infinity;
    for (const frame of frames) {
      const i = Number(frame.dataset.first);
      frame.style.display = i < first || i > last ? "none" : "";
      if (i < first || i > last) continue;
      const x = 16 + 1168 * (Number(frame.dataset.start) - start) / span;
      const w = 1168 * Number(frame.dataset.weight) / span;
      const y = bottom - 22 * (Number(frame.dataset.depth) - depth);
      const rect = frame.querySelector("rect");
      rect.setAttribute("x", x); rect.setAttribute("y", y); rect.setAttribute("width", w);
      const text = frame.querySelector("text");
      text.setAttribute("x", x + 6); text.setAttribute("y", y + 14);
      const cap = Math.max(0, Math.floor((w - 12) / 7));
      const label = Array.from(frame.dataset.label);
      text.textContent = label.length > cap ?
        (cap ? label.slice(0, cap - 1).join("") + "…" : "") : frame.dataset.label;
    }
    detail.textContent = root ? describe(root) : legend;
  }
  function search() {
    const query = window.prompt("Find functions containing (empty to clear):", "");
    if (query === null) return;
    const needle = query.trim().toLowerCase();
    const intervals = [];
    for (const frame of frames) {
      const found = needle !== "" && frame.dataset.label.toLowerCase().includes(needle);
      frame.classList.toggle("matched", found);
      if (found) {
        const start = Number(frame.dataset.start);
        intervals.push([start, start + Number(frame.dataset.weight)]);
      }
    }
    intervals.sort((a, b) => a[0] - b[0]);
    let end = 0, union = 0;
    for (const range of intervals) {
      union += Math.max(0, range[1] - Math.max(end, range[0]));
      end = Math.max(end, range[1]);
    }
    matches.textContent = needle ? "Matched " + (total ? 100 * union / total : 0).toFixed(2) + "%" : "";
  }
  function button(id, action) {
    const node = document.getElementById(id);
    node.addEventListener("click", action);
    node.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); action(); }
    });
  }
  for (const frame of frames) {
    frame.addEventListener("click", () => zoom(frame));
    frame.addEventListener("mouseenter", () => { detail.textContent = describe(frame); });
    frame.addEventListener("mouseleave", () => { detail.textContent = legend; });
  }
  button("reset", () => zoom(null));
  button("search", search);
  zoom(null);
})();
]]></script>
</svg>
)SVG";
}

} // namespace kernscope
