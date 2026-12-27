Icons of the commands
=====================
The pack "NativeLens Security Icons" (original vector art, SVG sources in _dev\NativeLens_Icons\svg): 85 commands, 9 colour themes, 5 sizes.

  icons\<command>.png                 the dark 16 px set, the default
  icons\<theme>\<size>\<command>.png  theme = light, dark, pine, rose, amber, crt, slate, mono-dark, mono-light; size = 16, 24, 32, 48, 64

The program takes icons\<theme in use>\16 when it starts (the name of the colour theme, lower case, spaces as "-"), otherwise icons\dark\16 or icons\light\16
by whether the theme is dark, otherwise this folder. The theme is read at start: a change of the theme while the program runs shows the new icons at the next start.
The size is 16 px for now; the image lists hold one size, the other sizes are there for a later high-DPI step.

Another command gets a picture by a file named <command>.png (see COMMANDS.md for the names; .ico and .bmp work too); a command without a file shows its text only.
/icons:<folder> uses another folder with the same layout.
