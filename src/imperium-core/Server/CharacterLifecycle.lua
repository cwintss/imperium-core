-- SPDX-License-Identifier: MPL-2.0
-- Internal composition over trusted Session identity and the existing writer/save path.
-- Bootstrap and Remote are deliberately independent of this module.
local Lifecycle = {}

local function copyBinding(binding)
    return {engineAccountId=binding.engineAccountId,sessionId=binding.sessionId,
        holderId=binding.holderId,generation=binding.generation}
end

function Lifecycle.new(writer, resolveIdentity, openSave)
    local service = {}
    local slots, retired, mappedSessions = {}, {}, {}
    local alive = true

    local function identity(session)
        if not alive or type(session)~="string" or retired[session] then return nil end
        local ok, binding=pcall(resolveIdentity,session)
        if not ok or type(binding)~="table" or binding.sessionId~=session
            or type(binding.engineAccountId)~="string" or type(binding.holderId)~="string"
            or type(binding.generation)~="string" then return nil end
        return copyBinding(binding)
    end

    local function current(slot)
        local original=slot.binding
        local binding=identity(original.sessionId)
        return slots[original.sessionId]==slot and binding and binding.engineAccountId==original.engineAccountId
            and binding.holderId==original.holderId and binding.generation==original.generation
    end

    local function deepCopy(value)
        if type(value)~="table" then return value end
        local result={}
        for key,item in pairs(value) do result[key]=deepCopy(item) end
        return result
    end

    local function view(slot)
        if not slot.loaded then return {status=slot.state,characterId=slot.character} end
        local stored = slot.loaded.payload
        local payload = {schema=stored.schema,value=stored.value}
        -- Callers get a detached copy; mutating it never changes the loaded slot.
        if stored.document then payload.document = deepCopy(stored.document) end
        if stored.modules then
            payload.modules = {}
            for namespace,fields in pairs(stored.modules) do
                local copy = {}
                for key,value in pairs(fields) do copy[key] = value end
                payload.modules[namespace] = copy
            end
        end
        return {status=slot.state,characterId=slot.character,version=slot.loaded.version,payload=payload}
    end

    function service.Select(session, character)
        local binding=identity(session)
        if not binding then return nil,"IDENTITY_REQUIRED" end
        if type(character)~="string" or not character:match("^[1-9]%d*$") then return nil,"INVALID_CHARACTER" end
        local prior=slots[session]
        if prior then
            if prior.character==character and current(prior) and (prior.state=="SELECTED" or prior.state=="ACTIVE") then
                return view(prior)
            end
            return nil,"SELECTION_BUSY"
        end

        local slot={binding=binding,character=character,state="LOADING"}
        slots[session]=slot
        local mapped,err=writer.MapAccount(session)
        if mapped then mappedSessions[session]=true end
        if not current(slot) or slot.state~="LOADING" then return nil,"STALE_SESSION" end
        local loaded
        if mapped then loaded,err=writer.LoadCharacter(session,character) end
        if not current(slot) or slot.state~="LOADING" then return nil,"STALE_SESSION" end
        if not loaded then slots[session]=nil;return nil,err or "UNKNOWN" end
        slot.loaded,slot.state=loaded,"SELECTED"
        return view(slot)
    end

    function service.Activate(session)
        local slot=slots[session]
        if not slot or not current(slot) then return nil,"IDENTITY_REQUIRED" end
        if slot.state=="ACTIVE" then return view(slot) end
        if slot.state~="SELECTED" then return nil,"SELECTION_BUSY" end
        local epoch=writer.NextSelectionEpoch()
        if not epoch then return nil,"UNKNOWN" end
        slot.epoch,slot.state=epoch,"ACTIVATING"
        local grant,err=writer.ActivateSelection(session,slot.character,epoch)
        if not current(slot) or slot.state~="ACTIVATING" then return nil,"STALE_SESSION" end
        local loaded
        if grant then loaded,err=writer.LoadCharacter(session,slot.character) end
        if not current(slot) or slot.state~="ACTIVATING" then return nil,"STALE_SESSION" end
        local save
        if loaded then
            save,err=openSave(session,slot.character,function()
                return slot.state=="ACTIVE" and current(slot) or false
            end)
        end
        if not current(slot) or slot.state~="ACTIVATING" then
            if save then save.Close() end
            return nil,"STALE_SESSION"
        end
        if not save then
            local _,release=service.Unload(session)
            return nil,release=="RELEASED" and (err or "ACTIVATION_UNPROVEN") or release
        end
        slot.loaded,slot.save,slot.state=loaded,save,"ACTIVE"
        return view(slot)
    end

    function service.Save(session, request, done)
        local slot=slots[session]
        if not slot or slot.state~="ACTIVE" or not current(slot) or type(request)~="table"
            or getmetatable(request)~=nil or request.characterId~=slot.character or type(done)~="function" then
            return {status="REJECTED",code="ACTIVE_SELECTION_REQUIRED"}
        end
        return slot.save.Save(request,function(outcome)
            if slot.state=="ACTIVE" and current(slot) then done(outcome) end
        end)
    end

    function service.Unload(session)
        local slot=slots[session]
        if not slot then return true,"RELEASED" end
        if slot.state=="UNLOADING" then return false,"UNKNOWN" end
        slot.state="UNLOADING" -- Fence local callbacks before touching SQL or closing handles.
        if slot.save then slot.save.Close();slot.save=nil end
        slot.loaded=nil
        local released,reason=true,"RELEASED"
        if slot.epoch then released,reason=writer.ReleaseSelection(session,slot.character,slot.epoch) end
        if released then
            if slots[session]==slot then slots[session]=nil end
            return true,"RELEASED"
        end
        slot.state="QUARANTINED"
        return false,reason=="DIRTY" and "DIRTY" or "UNKNOWN"
    end

    -- Register as PlayerIdentity's onIdentityRevoked callback in the isolated composition.
    function service.EndSession(session)
        if type(session)~="string" then return false,"IDENTITY_REQUIRED" end
        retired[session]=true
        local released,reason=service.Unload(session)
        if mappedSessions[session] then
            if writer.Revoke(session) then mappedSessions[session]=nil
            elseif released then return false,"UNKNOWN" end
        end
        return released,reason
    end

    function service.Close()
        alive=false
        local allReleased=true
        local ids={}
        for session in pairs(slots) do ids[#ids+1]=session end
        for _,session in ipairs(ids) do
            if not service.EndSession(session) then allReleased=false end
        end
        local closed=writer.Close()
        if not allReleased or not closed then return false,"RECOVERY_REQUIRED" end
        return true,"CLOSED"
    end

    return service
end

return Lifecycle
