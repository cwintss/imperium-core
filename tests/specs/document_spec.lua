-- SPDX-License-Identifier: MPL-2.0
local dir = arg[0]:match("^(.*[/\\])") or "./"
local server = dir .. "../src/imperium-core/Server/"
local Json = assert(loadfile(server .. "Json.lua"))()
local Document = assert(loadfile(server .. "CharacterDocument.lua"))()

local function sample()
    return {
        version = 2,
        validate = function(data)
            if math.type(data.pool) ~= "integer" or data.pool < 0 or data.pool > 1000 then return nil, "SAMPLE_INVALID" end
            for key in pairs(data) do if key ~= "pool" and key ~= "category" then return nil, "SAMPLE_INVALID" end end
            return data
        end,
        migrate = function(data, from)
            if from == 1 then return { pool = data.points or 0 } end
        end,
    }
end

return function(suite)
    suite:test("json encodes deterministically and round-trips", function()
        local value = { b = 1, a = { "x", true, 2.5 }, c = { z = "ş", y = {} } }
        local text = assert(Json.Encode(value))
        assert(text == '{"a":["x",true,2.5],"b":1,"c":{"y":{},"z":"ş"}}', text)
        local back = assert(Json.Decode(text))
        assert(back.a[3] == 2.5 and back.c.z == "ş" and math.type(back.b) == "integer")
        assert(Json.Encode(back) == text)
    end)
    suite:test("json escapes and surrogate pairs", function()
        local text = assert(Json.Encode({ s = 'a"b\\c\n\1' }))
        assert(text == '{"s":"a\\"b\\\\c\\n\\u0001"}', text)
        assert(Json.Decode('"\\ud83d\\ude00"') == "😀")
        assert(Json.Decode('"\\u00e7"') == "ç")
    end)
    suite:test("json rejects invalid input", function()
        for _, text in ipairs({ "", "{", "[1,]", '{"a":1,}', "01", "1.", ".5", "1e", "-", "nul", "null",
            '{"a":1,"a":2}', '"\\ud800"', '"\\x"', "[1] 2", '"a\nb"', "NaN", "1e999" }) do
            assert(Json.Decode(text) == nil, text)
        end
        local deep = string.rep("[", 40) .. string.rep("]", 40)
        assert(select(2, Json.Decode(deep)) == "JSON_TOO_DEEP")
    end)
    suite:test("json encoder rejects unsupported values", function()
        local cyclic = {}; cyclic.self = cyclic
        assert(select(2, Json.Encode(cyclic)) == "JSON_CYCLE")
        assert(select(2, Json.Encode({ x = 0 / 0 })) == "JSON_INVALID_NUMBER")
        assert(select(2, Json.Encode({ [true] = 1 })) == "JSON_INVALID_KEY")
        assert(select(2, Json.Encode({ f = print })) == "JSON_UNSUPPORTED_TYPE")
        assert(select(2, Json.Encode(setmetatable({}, {}))) == "JSON_UNSUPPORTED_TABLE")
        assert(select(2, Json.Encode({ s = "\255" })) == "JSON_INVALID_UTF8")
    end)
    suite:test("document validates structure like SQL", function()
        local doc = Document.new({ json = Json, modules = { sample = sample() } })
        assert(doc.Validate({ core = {}, modules = {} }))
        for index, bad in ipairs({
            {}, { core = {} }, { core = {}, modules = {}, extra = {} }, { core = 1, modules = {} },
            { core = {}, modules = { ["Bad"] = { version = 1, data = {} } } },
            { core = {}, modules = { x = { version = 0, data = {} } } },
            { core = {}, modules = { x = { version = 1.5, data = {} } } },
            { core = {}, modules = { x = { version = 1, data = 1 } } },
            { core = {}, modules = { x = { version = 1, data = {}, more = 1 } } },
        }) do
            assert(doc.Validate(bad) == nil, index)
        end
        local many = { core = {}, modules = {} }
        for i = 1, 33 do many.modules["m" .. i] = { version = 1, data = {} } end
        assert(doc.Validate(many) == nil)
        assert(select(2, doc.Validate({ core = { blob = string.rep("x", 70000) }, modules = {} })) == "DOCUMENT_TOO_LARGE")
    end)
    suite:test("document applies module validation, migration and keeps unknown sections", function()
        local doc = Document.new({ json = Json, modules = { sample = sample() } })
        local ok = assert(doc.Validate({ core = { name = "H" }, modules = {
            sample = { version = 2, data = { pool = 10 } },
            retired = { version = 7, data = { anything = { 1, 2 } } } } }))
        assert(ok.modules.retired.version == 7 and ok.modules.retired.data.anything[2] == 2)
        assert(select(2, doc.Validate({ core = {}, modules = { sample = { version = 2, data = { pool = -1 } } } })) == "SAMPLE_INVALID")
        local migrated = assert(doc.Validate({ core = {}, modules = { sample = { version = 1, data = { points = 5 } } } }))
        assert(migrated.modules.sample.version == 2 and migrated.modules.sample.data.pool == 5)
        assert(select(2, doc.Validate({ core = {}, modules = { sample = { version = 3, data = {} } } })) == "MODULE_MIGRATION_REQUIRED")
    end)
    suite:test("document encodes schema 2 payload and decodes stored text", function()
        local doc = Document.new({ json = Json, modules = { sample = sample() } })
        local document = { core = { name = "H" }, modules = { sample = { version = 2, data = { pool = 3 } } } }
        local text = assert(doc.Encode(7, document))
        assert(text == '{"document":{"core":{"name":"H"},"modules":{"sample":{"data":{"pool":3},"version":2}}},"schema":2,"value":7}', text)
        assert(doc.Encode(-1, document) == nil and doc.Encode(1000000, document) == nil)
        local back = assert(doc.Decode('{"core":{"name":"H"},"modules":{"sample":{"version":2,"data":{"pool":3}}}}'))
        assert(back.modules.sample.data.pool == 3)
        assert(doc.Decode(nil).modules and next(doc.Decode(nil).modules) == nil)
        assert(doc.Decode("{bad") == nil)
    end)
    suite:test("document sections are isolated per module", function()
        local doc = Document.new({ json = Json, modules = { sample = sample() } })
        local base = assert(doc.Validate({ core = { name = "H" }, modules = { other = { version = 1, data = { k = 1 } } } }))
        local updated = assert(doc.WithSection(base, "sample", { pool = 9 }))
        assert(updated.modules.sample.data.pool == 9 and updated.modules.other.data.k == 1)
        assert(base.modules.sample == nil, "input document is not mutated")
        assert(select(2, doc.WithSection(base, "unknown", {})) == "MODULE_UNKNOWN")
        assert(select(2, doc.WithSection(base, "sample", { pool = 5000 })) == "SAMPLE_INVALID")
        local data, version = doc.GetSection(updated, "sample")
        assert(data.pool == 9 and version == 2)
        data.pool = 1
        assert(updated.modules.sample.data.pool == 9, "GetSection returns a copy")
    end)
end
