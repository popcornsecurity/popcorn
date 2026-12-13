---
name: setup
description: First conversation after installing Popcorn. Use when the user asks to set up Popcorn, connect their AWS environment, or try the Popcorn demo.
---

Use the Popcorn skill for the actual workflow. Start with the engineer's question. If they asked for a demo, call popcorn_assess with source demo immediately and label the result synthetic. If they named a problem, focus on that problem.

Otherwise call popcorn_start, passing a path only for a selected infrastructure project. For an existing workspace offer to review changes. For a new user ask “What would you like to prevent in AWS?” Offer three short choices in the host's normal conversation: check my environment, try a 60-second synthetic demo, or investigate a specific risk.

Stay in chat. Do not ask for keys, edit files, install additional software, scan AWS or schedule jobs just because the plugin was installed. Explain any missing connection in plain language. Use the plugin's included local server and existing tools.
