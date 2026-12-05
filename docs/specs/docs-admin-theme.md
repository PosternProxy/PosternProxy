# Documentation Admin UI styling

- **Size:** Small
- **Zone:** Documentation
- **Status:** Built

Match the Hugo documentation to the existing Admin UI: slate navigation, the
dark logo, dark slate content surfaces and indigo links. Preserve the current content,
search, navigation and mobile menu. No application behavior or licensing changes.

Capture the actual Vue UI against the isolated local browser-test controller.
Use documentation-reserved example domains and addresses, with no production
data. Include the dashboard, proxy-host form and access-list editor, with captions
that distinguish example configuration from deployed traffic.

Verify the Hugo production build and desktop/mobile navigation, search, code
blocks and screenshot rendering. Run the repository check gate.

## Outcome

Implemented the Admin UI palette and copied its exact dark-logo asset. Added
three actual UI captures, descriptive alt text and example-data captions, plus
the capture script and refresh instructions. Updated the homepage navigation
columns to the theme's supported Markdown syntax.
The documentation shell fills the viewport with a consistent dark background.
A compact fixed top bar contains branding and search; the navigation and page
outline sit below it. Articles stay within a 50rem reading column, following
the documentation layouts supplied as references. This keeps screenshots and
paragraphs readable on wide screens without contrasting white outer gutters.

Validation: `hugo --gc --minify` passed, as did `go run ./scripts/check`.
Chromium checks covered documentation pages, screenshot/logo loading, search
and mobile navigation. The refined layout was checked at 2267, 1440, 1024,
768, 390 and 320 pixels, with article widths capped at 50rem, no horizontal
overflow and no browser errors. Desktop and mobile screenshots were visually
reviewed.

Preview troubleshooting: concurrent Hugo servers sharing `public/` produced
mixed old/new page layouts. Consolidated the preview to one process with
`--disableFastRender --renderToMemory` and documented that development command
so production builds cannot overwrite preview pages.
