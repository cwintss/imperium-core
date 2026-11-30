-- SPDX-License-Identifier: MPL-2.0
-- Isolated fixture for M3's required, versioned numeric module field.
return {
    id="m5_persistence_probe", version="1.0.0", requires_core_api=1,
    requires_modules={}, optional_modules={}, capabilities={}, routes={},
    data={key="required", version=1, required=true,
        fields={value={kind="integer",min=0,max=999999}}},
    OnActivate=function() return true end,
}
