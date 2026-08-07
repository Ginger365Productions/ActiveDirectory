\# Active Directory Schema Attribute Creation \& User Class Registration



This PowerShell script automates the safe creation of \*\*Active Directory schema attributes\*\* from a CSV file and ensures each attribute is correctly \*\*registered against the `user` class\*\*. It is designed for controlled schema extension scenarios where validation, duplicate handling, and predictable behaviour are essential.



> Creates Active Directory schema attributes from a CSV file and registers them against the user class.  

> Includes duplicate `lDAPDisplayName` handling so existing attributes are safely queued for user‑class registration rather than failing the row.



\---



\## ✨ Features



\### ✔ CSV‑Driven Schema Attribute Creation

The script reads a CSV file containing attribute definitions and automatically creates any missing `attributeSchema` objects.



\*\*Required CSV columns:\*\*

\- `ldapDisplayName`

\- `adminDisplayName`

\- `attributeId` (OID)

\- `attributeSyntax`

\- `oMSyntax`

\- `ValueType` (`Single` or `Multi`)



\*\*Optional CSV columns:\*\*

\- `searchFlags`

\- `description`

\- `rangeLower`

\- `rangeUpper`



\---



\### ✔ Strong Validation \& Error Handling

Before touching the schema, the script validates:



\- Required CSV columns  

\- `ldapDisplayName` format (ASCII, no spaces/special chars)  

\- OID structure  

\- Blank rows  

\- Duplicate attributes via:

&#x20; - CN/DN lookup  

&#x20; - `lDAPDisplayName` lookup  

&#x20; - OID lookup  



Invalid rows are safely skipped with clear error messages.



\---



\### ✔ Automatic User Class Registration

After creating or detecting existing attributes, the script ensures each attribute is added to the \*\*`mayContain`\*\* list of the \*\*User\*\* class.



If the attribute is already present, it is skipped safely.



\---



\### ✔ Safe Duplicate Handling

If AD reports that an attribute already exists, the script:



\- Treats it as existing  

\- Queues it for user‑class registration  

\- Continues processing  



This makes the script \*\*idempotent\*\* — safe to run repeatedly.



\---



\### ✔ Schema Cache Refresh

After creating attributes or updating the user class, the script triggers a schema cache refresh via RootDSE.



\---



\## 📁 CSV Format Example



```csv

ldapDisplayName,adminDisplayName,attributeId,attributeSyntax,oMSyntax,ValueType,searchFlags,description

ukDefActualEndDate,UK Defence Actual End Date,1.2.840.113556.1.8000.2554.100.1.21,2.5.5.12,24,Single,0,Stores the actual end date for UK Defence personnel



