-- SPDX-License-Identifier: MPL-2.0
-- An isolated required namespace, independent from the character root.
return {
    id="m5_schema_probe",version="1.0.0",requires_core_api=1,
    requires_modules={},optional_modules={},capabilities={},routes={},
    data={key="schema_probe",version=2,required=true,fields={
        points={kind="integer",min=0,max=9999},
        bonus={kind="integer",min=0,max=19998}
    }},
    OnActivate=function()return true end,
}
