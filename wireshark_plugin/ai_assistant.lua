-- ai_assistant.lua
-- Natural-language assistant for Wireshark (Arabic/English).
--
-- The Lua side only renders dialogs and performs a small, fixed set of GUI
-- actions.  All analysis and model calls happen in the local Python bridge.
-- Install with setup.ps1; see README.md for details.
--
-- This file must be saved as UTF-8 without a BOM.

set_plugin_info({
    version = "0.1.0",
    author = "Wireshark AI Assistant",
    description = "Ask Wireshark questions in Arabic or English and apply safe GUI actions.",
    repository = "local",
})

if not gui_enabled() then
    return
end

local APP = "Wireshark AI Assistant"
local VERSION = "0.1.0"
local SEP = package.config:sub(1, 1)
local IS_WINDOWS = (SEP == "\\")

local function env(name)
    local value = os.getenv(name)
    if value and value ~= "" then
        return value
    end
    return nil
end

local function data_dir()
    if IS_WINDOWS then
        local appdata = env("APPDATA")
        if appdata then
            return appdata .. "\\Wireshark\\ai_assistant"
        end
        local profile = env("USERPROFILE")
        if profile then
            return profile .. "\\AppData\\Roaming\\Wireshark\\ai_assistant"
        end
        return nil
    end
    local xdg = env("XDG_DATA_HOME")
    if xdg then
        return xdg .. "/wireshark/ai_assistant"
    end
    local home = env("HOME")
    if home then
        return home .. "/.local/share/wireshark/ai_assistant"
    end
    return nil
end

local DATA_DIR = data_dir()
local INSTALL_PATH = DATA_DIR and (DATA_DIR .. SEP .. "install.lua") or nil
local SESSION_PATH = DATA_DIR and (DATA_DIR .. SEP .. "session.json") or nil
local LAST_JOB_PATH = DATA_DIR and (DATA_DIR .. SEP .. "last_job.txt") or nil

local busy = false
local last_job = nil
local last_original_filter = nil
local run_request
local ask

math.randomseed(os.time() + math.floor(os.clock() * 100000))

-- --------------------------------------------------------------------- files
local function file_exists(path)
    if not path then
        return false
    end
    local handle = io.open(path, "rb")
    if handle then
        handle:close()
        return true
    end
    return false
end

local function file_read(path)
    if not path then
        return nil
    end
    local handle = io.open(path, "rb")
    if not handle then
        return nil
    end
    local data = handle:read("*a")
    handle:close()
    return data
end

local function file_write(path, content)
    local handle, err = io.open(path, "wb")
    if not handle then
        return false, tostring(err)
    end
    local ok, write_err = handle:write(content)
    handle:close()
    if not ok then
        return false, tostring(write_err)
    end
    return true
end

local function write_atomic(path, content)
    local temp = path .. ".tmp"
    local ok, err = file_write(temp, content)
    if not ok then
        return false, err
    end
    os.remove(path)
    local renamed, rename_err = os.rename(temp, path)
    if not renamed then
        os.remove(temp)
        return false, tostring(rename_err)
    end
    return true
end

local function write_text(path, content)
    return write_atomic(path, content)
end

local function tail_file(path, max_lines)
    local data = file_read(path)
    if not data or data == "" then
        return ""
    end
    local lines = {}
    for line in (data .. "\n"):gmatch("(.-)\n") do
        lines[#lines + 1] = line
    end
    local start = math.max(1, #lines - (max_lines or 60) + 1)
    local out = {}
    for i = start, #lines do
        out[#out + 1] = lines[i]
    end
    return table.concat(out, "\n")
end

local function plugin_log(message)
    if not DATA_DIR then
        return
    end
    local path = DATA_DIR .. SEP .. "plugin.log"
    local handle = io.open(path, "ab")
    if handle then
        handle:write(os.date("%Y-%m-%dT%H:%M:%S "), tostring(message), "\n")
        handle:close()
    end
end

-- ----------------------------------------------------------------------- JSON
local function json_escape(value)
    local text = tostring(value)
    local out = {}
    for i = 1, #text do
        local byte = text:byte(i)
        local char = text:sub(i, i)
        if char == '"' then
            out[#out + 1] = '\\"'
        elseif char == "\\" then
            out[#out + 1] = "\\\\"
        elseif char == "\n" then
            out[#out + 1] = "\\n"
        elseif char == "\r" then
            out[#out + 1] = "\\r"
        elseif char == "\t" then
            out[#out + 1] = "\\t"
        elseif byte < 32 then
            out[#out + 1] = string.format("\\u%04x", byte)
        else
            out[#out + 1] = char
        end
    end
    return table.concat(out)
end

local function json_string(value)
    return '"' .. json_escape(value) .. '"'
end

local function is_array(value)
    local count = 0
    local max_index = 0
    for key in pairs(value) do
        count = count + 1
        if type(key) ~= "number" or key < 1 or key % 1 ~= 0 then
            return false
        end
        if key > max_index then
            max_index = key
        end
    end
    return count > 0 and count == max_index
end

local function json_encode(value)
    local kind = type(value)
    if kind == "nil" then
        return "null"
    elseif kind == "boolean" then
        return value and "true" or "false"
    elseif kind == "number" then
        if value ~= value or value == math.huge or value == -math.huge then
            return "null"
        end
        return tostring(value)
    elseif kind == "string" then
        return json_string(value)
    elseif kind == "table" then
        local parts = {}
        if is_array(value) then
            for i = 1, #value do
                parts[#parts + 1] = json_encode(value[i])
            end
            return "[" .. table.concat(parts, ",") .. "]"
        end
        for key, item in pairs(value) do
            if item ~= nil then
                parts[#parts + 1] = json_string(tostring(key)) .. ":" .. json_encode(item)
            end
        end
        return "{" .. table.concat(parts, ",") .. "}"
    end
    return json_string(tostring(value))
end

-- --------------------------------------------------------------------- paths
local function quote_arg(value)
    local text = tostring(value or "")
    text = text:gsub('"', '')
    return '"' .. text .. '"'
end

local function file_url(path)
    local text = tostring(path or ""):gsub("\\", "/")
    text = text:gsub("%%", "%%25")
    text = text:gsub(" ", "%%20")
    text = text:gsub("#", "%%23")
    text = text:gsub("%?", "%%3F")
    return "file:///" .. text
end

local function load_install()
    if not INSTALL_PATH or not file_exists(INSTALL_PATH) then
        return nil, "install.lua is missing"
    end
    local source = file_read(INSTALL_PATH)
    if not source then
        return nil, "install.lua could not be read"
    end
    local chunk, err = load(source, "@install.lua")
    if not chunk then
        return nil, "install.lua is invalid: " .. tostring(err)
    end
    local ok, value = pcall(chunk)
    if not ok or type(value) ~= "table" or value.schema ~= 1 then
        return nil, "install.lua has an unsupported format"
    end
    if not value.pythonw or not value.bridge_dir or not value.config_path then
        return nil, "install.lua is incomplete"
    end
    return value
end

local function install_problem(install)
    if not install then
        return "install.lua is missing"
    end
    if not file_exists(install.pythonw) then
        return "pythonw.exe was not found: " .. tostring(install.pythonw)
    end
    if not file_exists(install.config_path) then
        return "config.json was not found: " .. tostring(install.config_path)
    end
    if not file_exists(install.wait_vbs) then
        return "wait_for_file.vbs was not found: " .. tostring(install.wait_vbs)
    end
    return nil
end

local function new_job_id()
    return os.date("%Y%m%d-%H%M%S") .. "-" .. string.format("%04x", math.random(0, 0xffff))
end

local function response_path(job)
    return DATA_DIR .. SEP .. "jobs" .. SEP .. job .. SEP .. "response.lua"
end

local function observations_path(job)
    return DATA_DIR .. SEP .. "jobs" .. SEP .. job .. SEP .. "observations.json"
end

local function bridge_log_path(job)
    return DATA_DIR .. SEP .. "jobs" .. SEP .. job .. SEP .. "bridge.log"
end

-- ------------------------------------------------------------------ launching
local function launch_bridge(install, job, mode, request_file)
    local args = {
        quote_arg(install.pythonw),
        quote_arg(install.bridge_dir .. SEP .. "run_bridge.py"),
        "--config", quote_arg(install.config_path),
        "--job", quote_arg(job),
        "--mode", quote_arg(mode),
    }
    if request_file then
        args[#args + 1] = "--request"
        args[#args + 1] = quote_arg(request_file)
    end
    local command = 'start "" /B ' .. table.concat(args, " ")
    local ok, how, code = os.execute(command)
    if ok == nil then
        return false, "تعذر تشغيل الجسر / Could not launch the bridge (" .. tostring(how) .. ", " .. tostring(code) .. ")"
    end
    return true
end

local function wait_for_response(install, response_file)
    local timeout = tonumber(install.timeout_seconds) or 420
    local command = "wscript //nologo " .. quote_arg(install.wait_vbs) .. " "
        .. quote_arg(response_file) .. " " .. tostring(timeout)
    local handle = io.popen(command)
    if not handle then
        return false, "تعذر تشغيل wscript لانتظار الرد / Could not start the response waiter."
    end
    handle:read("*a")
    handle:close()
    if file_exists(response_file) then
        return true
    end
    return false, "انتهت مهلة انتظار المساعد / Timed out waiting for the assistant."
end

local function read_response(path)
    local source = file_read(path)
    if not source or source == "" then
        return nil, "The assistant returned an empty response."
    end
    local chunk, err = load(source, "@response.lua")
    if not chunk then
        return nil, "The assistant response could not be parsed: " .. tostring(err)
    end
    local ok, value = pcall(chunk)
    if not ok or type(value) ~= "table" then
        return nil, "The assistant response has an unexpected shape: " .. tostring(value)
    end
    return value
end

-- ------------------------------------------------------------------- actions
local function apply_lua_filter(filter)
    set_filter(filter or "")
    apply_filter()
end

local function execute_action(action)
    local kind = tostring(action.action or "")
    if kind == "apply_filter" then
        apply_lua_filter(action.filter)
        return "filter applied"
    elseif kind == "clear_filter" then
        apply_lua_filter("")
        return "filter cleared"
    elseif kind == "isolate_frame" then
        local frame = tonumber(action.frame)
        if not frame or frame < 1 then
            error("Invalid frame number")
        end
        apply_lua_filter("frame.number == " .. tostring(math.floor(frame)))
        return "isolated frame " .. tostring(math.floor(frame))
    elseif kind == "colorize" then
        local slot = tonumber(action.color_slot)
        if not slot or slot < 1 or slot > 10 then
            error("Invalid color slot")
        end
        set_color_filter_slot(math.floor(slot), tostring(action.filter or ""))
        apply_filter()
        return "color slot " .. tostring(math.floor(slot)) .. " applied"
    elseif kind == "clear_color" then
        local slot = tonumber(action.color_slot)
        if not slot or slot < 1 or slot > 10 then
            error("Invalid color slot")
        end
        set_color_filter_slot(math.floor(slot), "")
        apply_filter()
        return "color slot " .. tostring(math.floor(slot)) .. " cleared"
    elseif kind == "clear_all_colors" then
        for i = 1, 10 do
            set_color_filter_slot(i, "")
        end
        apply_filter()
        return "color slots cleared"
    elseif kind == "reload_packets" then
        reload_packets()
        apply_filter()
        return "capture reloaded"
    elseif kind == "redissect_packets" then
        redissect_packets()
        apply_filter()
        return "packets redissected"
    elseif kind == "copy_to_clipboard" then
        copy_to_clipboard(tostring(action.text or ""))
        return "copied to clipboard"
    end
    error("Unknown action: " .. kind)
end

local function execute_actions(actions, progress, start_round)
    local observations = {}
    if type(actions) ~= "table" then
        return { actions = observations, context = { display_filter = get_filter() or "" } }
    end
    for index, action in ipairs(actions) do
        if progress and progress:stopped() then
            observations[#observations + 1] = {
                call_id = tostring(action.call_id or ""),
                action = tostring(action.action or ""),
                ok = false,
                detail = "cancelled by the user",
            }
            break
        end
        local ok, result = pcall(execute_action, action)
        observations[#observations + 1] = {
            call_id = tostring(action.call_id or ""),
            action = tostring(action.action or ""),
            ok = ok and true or false,
            detail = ok and tostring(result or "") or tostring(result or "unknown error"),
        }
        if progress then
            local fraction = math.min(0.9, 0.15 + 0.1 * (start_round or 1) + 0.05 * index)
            pcall(function() progress:update(fraction, "Applying action " .. tostring(index)) end)
        end
    end
    return {
        actions = observations,
        context = {
            display_filter = get_filter() or "",
            selected_frame = nil,
        },
    }
end

-- ----------------------------------------------------------------------- UI
local function show_text_window(title, body, buttons)
    local win = TextWindow.new(title)
    win:set(body or "")
    win:set_editable(false)
    for _, button in ipairs(buttons or {}) do
        win:add_button(button[1], button[2])
    end
    return win
end

local function show_setup_help(reason)
    local lines = {
        "لم يتم إعداد المساعد بعد. / The assistant is not configured yet.",
        "",
        reason or "",
        "",
        "شغّل setup.ps1 مرة واحدة من مجلد المشروع، ثم أعد تشغيل Wireshark.",
        "Run setup.ps1 once from the project folder, then restart Wireshark.",
        "",
        "Data directory:",
        DATA_DIR or "(APPDATA is not available)",
        "",
        "Install file expected at:",
        INSTALL_PATH or "(unknown)",
    }
    show_text_window(APP .. " — Setup / الإعداد", table.concat(lines, "\n"), {
        { "Copy / نسخ", function() copy_to_clipboard(table.concat(lines, "\n")) end },
    })
end

local function show_error_response(response)
    local lines = { tostring(response.message or "Assistant error") }
    if response.detail and response.detail ~= "" then
        lines[#lines + 1] = ""
        lines[#lines + 1] = tostring(response.detail)
    end
    if response.log_path and response.log_path ~= "" then
        lines[#lines + 1] = ""
        lines[#lines + 1] = "Log: " .. tostring(response.log_path)
    end
    if response.code == "config" then
        lines[#lines + 1] = ""
        lines[#lines + 1] = "أعد تشغيل setup.ps1 لتحديث الإعدادات والمفتاح."
        lines[#lines + 1] = "Run setup.ps1 again to update the settings and API key."
    end
    show_text_window(APP .. " — Error / خطأ", table.concat(lines, "\n"), {
        { "Copy / نسخ", function() copy_to_clipboard(table.concat(lines, "\n")) end },
    })
end

local diagnostics

local function show_answer(response)
    local answer = tostring(response.message or "")
    local current = get_filter() or ""
    local buttons = {
        { "Copy / نسخ", function() copy_to_clipboard(answer) end },
        { "Diagnostics / تشخيص", function() diagnostics() end },
    }
    if last_original_filter and last_original_filter ~= current then
        local restore = last_original_filter
        buttons[#buttons + 1] = {
            "Restore filter / استعادة الفلتر",
            function()
                set_filter(restore)
                apply_filter()
            end,
        }
    end
    local win = show_text_window(APP .. " — Answer / الإجابة", answer, buttons)
    win:add_button("Follow-up / متابعة", function()
        win:close()
        ask("", nil, false)
    end)
end

diagnostics = function()
    local install, install_err = load_install()
    local lines = {
        APP .. " " .. VERSION,
        "Lua: " .. tostring(lua_release and lua_release() or _VERSION),
        "Wireshark: " .. tostring(get_version and get_version() or "unknown"),
        "",
        "Data dir: " .. tostring(DATA_DIR),
        "Install file: " .. tostring(INSTALL_PATH) .. (file_exists(INSTALL_PATH) and " (found)" or " (missing)"),
        "Config: " .. tostring(install and install.config_path or "(not loaded)"),
        "Pythonw: " .. tostring(install and install.pythonw or "(not loaded)"),
        "Bridge dir: " .. tostring(install and install.bridge_dir or "(not loaded)"),
        "Install error: " .. tostring(install_err or "none"),
        "",
        "Session file: " .. tostring(SESSION_PATH) .. (file_exists(SESSION_PATH) and " (found)" or " (none)"),
    }
    local job = last_job or (LAST_JOB_PATH and file_read(LAST_JOB_PATH) or nil)
    if job and job ~= "" then
        job = job:gsub("%s+$", "")
        lines[#lines + 1] = ""
        lines[#lines + 1] = "Last job: " .. job
        local log = tail_file(bridge_log_path(job), 80)
        lines[#lines + 1] = log ~= "" and ("--- bridge.log ---\n" .. log) or "(no bridge log yet)"
    end
    local buttons = {
        { "Copy / نسخ", function() copy_to_clipboard(table.concat(lines, "\n")) end },
        { "Clear conversation / مسح المحادثة", function()
            if SESSION_PATH then
                os.remove(SESSION_PATH)
            end
            copy_to_clipboard("Conversation cleared.")
        end },
        { "Open data folder / فتح المجلد", function()
            if DATA_DIR then
                browser_open_url(file_url(DATA_DIR))
            end
        end },
    }
    show_text_window(APP .. " — Diagnostics / تشخيص", table.concat(lines, "\n"), buttons)
end

-- --------------------------------------------------------------------- flow
local function run_phase(install, job, mode, request_file, progress, round)
    local resp_path = response_path(job)
    os.remove(resp_path)
    if progress then
        local fraction = math.min(0.9, 0.12 + 0.1 * (tonumber(round) or 1))
        pcall(function() progress:update(fraction, "Waiting for the assistant") end)
    end
    local launched, launch_err = launch_bridge(install, job, mode, request_file)
    if not launched then
        return nil, launch_err
    end
    local waited, wait_err = wait_for_response(install, resp_path)
    if not waited then
        local log = tail_file(bridge_log_path(job), 60)
        local detail = wait_err or "No response."
        if log ~= "" then
            detail = detail .. "\n\n--- bridge.log ---\n" .. log
        else
            detail = detail .. "\n\nLog path: " .. bridge_log_path(job)
        end
        return nil, detail
    end
    local response, read_err = read_response(resp_path)
    if not response then
        return nil, read_err
    end
    response.round = tonumber(response.round) or round
    return response
end

run_request = function(request_text, selected_frame, reset_history)
    if busy then
        report_failure("المساعد يعمل بالفعل على طلب آخر. / The assistant is already working on another request.")
        return
    end
    if not IS_WINDOWS then
        report_failure("هذه الإضافة تعمل على Windows فقط حالياً. / This add-on currently supports Windows only.")
        return
    end
    if not DATA_DIR then
        report_failure("تعذر تحديد مجلد بيانات Wireshark. / Could not locate the Wireshark data directory.")
        return
    end
    local install, err = load_install()
    if not install then
        show_setup_help(err)
        return
    end
    local problem = install_problem(install)
    if problem then
        show_setup_help(problem)
        return
    end

    busy = true
    local job = new_job_id()
    last_job = job
    last_original_filter = get_filter() or ""
    write_text(LAST_JOB_PATH, job)
    local request_file = DATA_DIR .. SEP .. "inbox-" .. job .. ".json"
    local context = {
        wireshark_version = tostring(get_version and get_version() or "unknown"),
        display_filter = get_filter() or "",
        reset_history = reset_history and true or false,
    }
    if selected_frame then
        local frame = tonumber(selected_frame)
        if frame and frame >= 1 then
            context.selected_frame = math.floor(frame)
        end
    end
    local request_payload = {
        protocol_version = 1,
        mode = "start",
        job_id = job,
        request = request_text,
        context = context,
    }
    local written, write_err = write_text(request_file, json_encode(request_payload))
    if not written then
        busy = false
        report_failure("تعذر كتابة طلب المساعد: " .. tostring(write_err))
        return
    end

    local progress
    pcall(function() progress = ProgDlg.new(APP, "Starting") end)
    local ok, flow_err = pcall(function()
        local response, phase_err = run_phase(install, job, "start", request_file, progress, 1)
        if not response then
            error(phase_err or "No response")
        end
        local guard = 0
        while response.status == "actions" do
            guard = guard + 1
            if guard > 12 then
                error("Too many Wireshark action turns.")
            end
            if progress and progress:stopped() then
                error("cancelled by the user")
            end
            local observations = execute_actions(response.actions, progress, response.round)
            local written_obs, obs_err = write_text(observations_path(job), json_encode(observations))
            if not written_obs then
                error("تعذر حفظ نتائج الإجراءات: " .. tostring(obs_err))
            end
            response, phase_err = run_phase(install, job, "resume", nil, progress, (response.round or 1) + 1)
            if not response then
                error(phase_err or "No response")
            end
        end
        if progress then
            pcall(function() progress:update(1.0, "Done") end)
        end
        if response.status == "final" then
            show_answer(response)
        elseif response.status == "error" then
            show_error_response(response)
        else
            show_error_response({
                message = "رد غير مفهوم من المساعد. / The assistant returned an unknown response.",
                detail = "status=" .. tostring(response.status),
                log_path = bridge_log_path(job),
            })
        end
    end)
    if progress then
        pcall(function() progress:close() end)
    end
    busy = false
    if not ok then
        plugin_log("request failed: " .. tostring(flow_err))
        local detail = tostring(flow_err or "unknown error")
        if detail ~= "cancelled by the user" then
            show_error_response({
                message = "تعذر إكمال الطلب. / The request could not be completed.",
                detail = detail,
                log_path = bridge_log_path(job),
            })
        end
    end
end

ask = function(prefill, selected_frame, reset_history)
    if busy then
        report_failure("المساعد يعمل بالفعل على طلب آخر. / The assistant is already working on another request.")
        return
    end
    if not IS_WINDOWS then
        report_failure("هذه الإضافة تعمل على Windows فقط حالياً. / This add-on currently supports Windows only.")
        return
    end
    local install, install_err = load_install()
    if not install then
        show_setup_help(install_err)
        return
    end
    local problem = install_problem(install)
    if problem then
        show_setup_help(problem)
        return
    end
    new_dialog(APP, function(value)
        local text = tostring(value or ""):match("^%s*(.-)%s*$")
        if text == "" then
            return
        end
        run_request(text, selected_frame, reset_history)
    end, {
        name = "Request (العربية أو English)",
        value = prefill or "",
    })
end

local function new_conversation()
    if SESSION_PATH then
        os.remove(SESSION_PATH)
    end
    last_job = nil
    show_text_window(APP .. " — New conversation / محادثة جديدة", "تم مسح سياق المحادثة السابقة.\nThe previous conversation context was cleared.", {})
end

local function packet_menu_action(frame_field)
    local frame = nil
    if frame_field and frame_field.value ~= nil then
        frame = tonumber(tostring(frame_field.value))
    end
    ask("", frame, false)
end

-- --------------------------------------------------------------------- menus
if IS_WINDOWS then
    register_menu("AI Assistant/Ask… (اسأل)", function()
        ask("", nil, false)
    end, MENU_TOOLS_UNSORTED)

    register_menu("AI Assistant/New conversation (محادثة جديدة)", function()
        new_conversation()
    end, MENU_TOOLS_UNSORTED)

    register_menu("AI Assistant/Diagnostics (تشخيص)", function()
        diagnostics()
    end, MENU_TOOLS_UNSORTED)

    register_menu("AI Assistant/Setup help (الإعداد)", function()
        local install, err = load_install()
        if install then
            local problem = install_problem(install)
            if not problem then
                show_text_window(
                    APP .. " — Setup / الإعداد",
                    "المساعد مثبت وجاهز.\nThe assistant is installed.\n\n"
                        .. "Config: " .. tostring(install.config_path) .. "\n"
                        .. "Bridge: " .. tostring(install.bridge_dir),
                    { { "Copy / نسخ", function() copy_to_clipboard(tostring(install.config_path)) end } }
                )
                return
            end
            show_setup_help(problem)
            return
        end
        show_setup_help(err)
    end, MENU_TOOLS_UNSORTED)

    register_packet_menu("AI Assistant/Ask about this packet (اسأل عن الحزمة)", function(frame_field)
        packet_menu_action(frame_field)
    end, "frame.number")
end
