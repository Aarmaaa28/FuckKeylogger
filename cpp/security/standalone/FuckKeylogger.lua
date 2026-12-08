script_name('FuckKeylogger')
script_author('Aarmaaa28')
script_version('1.0.0')
script_version_number(1)
script_description('Monitor outgoing URLs, optionally block requests, and unload flagged scripts.')

local ffi_ok, ffi = pcall(require, 'ffi')

local chat_prefix = '{FFFFFF}[FuckKeylogger] {FF6B6B}'
local api, imgui, ui

local function refresh()
  ui.enabled[0] = api.is_enabled()
  ui.scan_scripts[0] = api.scan_scripts()
  ui.auto_unload[0] = api.auto_unload()
  ui.block_urls[0] = api.block_urls()
  ui.monitor_native_network[0] = api.monitor_native_network()
  imgui.StrCopy(ui.scripts, table.concat(api.trusted_scripts(), '\n'))
  imgui.StrCopy(ui.domains, table.concat(api.trusted_domains(), '\n'))
end

local imgui_ok, imgui_module = pcall(require, 'mimgui')
if ffi_ok and type(ffi) == 'table' and imgui_ok and type(imgui_module) == 'table' then
  imgui = imgui_module
  local ui_ok = pcall(function()
    ui = {
      open = imgui.new.bool(false),
      enabled = imgui.new.bool(true),
      scan_scripts = imgui.new.bool(true),
      auto_unload = imgui.new.bool(true),
      block_urls = imgui.new.bool(true),
      monitor_native_network = imgui.new.bool(true),
      scripts = imgui.new.char[8192](),
      domains = imgui.new.char[4096]()
    }

    imgui.OnFrame(function()
      return ui.open[0]
    end, function()
      imgui.SetNextWindowSize(imgui.ImVec2(520, 0), imgui.Cond.FirstUseEver)
      imgui.Begin('FuckKeylogger', ui.open, imgui.WindowFlags.AlwaysAutoResize)

      if imgui.Checkbox('Enable monitoring', ui.enabled) then
        api.set_enabled(ui.enabled[0])
        ui.enabled[0] = api.is_enabled()
      end
      if imgui.Checkbox('Scan scripts at startup', ui.scan_scripts) then
        api.set_scan_scripts(ui.scan_scripts[0])
      end
      if imgui.Checkbox('Unload flagged scripts automatically', ui.auto_unload) then
        api.set_auto_unload(ui.auto_unload[0])
      end
      if imgui.Checkbox('Block flagged URLs', ui.block_urls) then
        api.set_block_urls(ui.block_urls[0])
      end
      if imgui.Checkbox('Monitor native network calls', ui.monitor_native_network) then
        api.set_monitor_native_network(ui.monitor_native_network[0])
      end

      imgui.Text('Trusted scripts')
      imgui.TextWrapped('One filename, path, SHA-256 hash, or sha256:<hash> per line.')
      imgui.InputTextMultiline('##trusted_scripts', ui.scripts, ffi.sizeof(ui.scripts), imgui.ImVec2(0, 90))

      imgui.Text('Trusted domains')
      imgui.TextWrapped('One domain per line. Subdomains are included; invalid entries are ignored.')
      imgui.InputTextMultiline('##trusted_domains', ui.domains, ffi.sizeof(ui.domains), imgui.ImVec2(0, 90))

      if imgui.Button('Save trust lists') then
        local scripts, domains = {}, {}
        for line in ffi.string(ui.scripts):gmatch('[^\r\n]+') do scripts[#scripts + 1] = line end
        for line in ffi.string(ui.domains):gmatch('[^\r\n]+') do domains[#domains + 1] = line end
        api.set_trusted_scripts(scripts)
        api.set_trusted_domains(domains)
        refresh()
      end

      imgui.TextWrapped('Settings are saved automatically. Trust lists are saved when you click Save trust lists.')
      imgui.End()
    end)
  end)
  if not ui_ok then imgui = nil end
end

function main()
  while not rawget(_G, 'fuck_keylogger') do wait(250) end
  api = rawget(_G, 'fuck_keylogger')
  if ui then refresh() end
  if type(isSampAvailable) == 'function' then
    while not isSampAvailable() do wait(100) end
  end

  if imgui and type(sampRegisterChatCommand) == 'function' then
    sampRegisterChatCommand('fkl', function()
      refresh()
      ui.open[0] = not ui.open[0]
    end)
    pcall(sampAddChatMessage, chat_prefix .. 'Type /fkl to open or close the settings window.', 0x2ECC71)
  elseif imgui then
    -- Fallback when SAMPFUNCS chat command registration is unavailable on PC MoonLoader.
    if type(addEventHandler) == 'function' then
      addEventHandler('onWindowMessage', function(msg, wparam)
        if msg == 0x0100 and wparam == 0x79 then -- WM_KEYDOWN + VK_F10
          refresh()
          ui.open[0] = not ui.open[0]
        end
      end)
    end
  else
    pcall(sampAddChatMessage, chat_prefix .. 'The settings window is unavailable. Current settings are still applied.', 0xF1C40F)
  end

  -- The native dispatcher needs this trusted state to yield on the main thread.
  while true do
    wait(250)
  end
end
