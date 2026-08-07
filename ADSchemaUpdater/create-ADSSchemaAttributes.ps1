<#
.SYNOPSIS
    Creates Active Directory schema attributes from a CSV file and registers them against the user class.

.DESCRIPTION
    This script reads custom AD schema attributes from CSV, creates missing attributeSchema objects,
    checks whether each attribute is registered in the user class mayContain list, and adds missing
    attributes to the user class.

    This version includes duplicate lDAPDisplayName handling. If New-ADObject reports that the
    lDAPDisplayName already exists, the script treats the attribute as existing and queues it for
    user-class registration rather than failing the row.

.CSV REQUIRED COLUMNS
    ldapDisplayName
    adminDisplayName
    attributeId
    attributeSyntax
    oMSyntax
    ValueType

.CSV OPTIONAL COLUMNS
    searchFlags
    description
    rangeLower
    rangeUpper

.VALUE TYPE OPTIONS
    Single
    Multi

.EXAMPLE
    .\create-ADSSchemaAttributes.ps1 -CsvPath .\attributes.csv -WhatIf

.EXAMPLE
    .\create-ADSSchemaAttributes.ps1 -CsvPath .\attributes.csv
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path $_ })]
    [string]$CsvPath
)

function Test-IsBlank {
    param(
        [AllowNull()]
        [string]$Value
    )
    return [string]::IsNullOrWhiteSpace($Value)
}

function Test-RequiredCsvColumns {
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$CsvData,
        [Parameter(Mandatory = $true)]
        [string[]]$RequiredColumns
    )

    if (-not $CsvData -or $CsvData.Count -eq 0) {
        throw "CSV file contains no usable rows."
    }

    $csvColumns = $CsvData[0].PSObject.Properties.Name

    foreach ($column in $RequiredColumns) {
        if ($column -notin $csvColumns) {
            throw "CSV file is missing required column: '$column'. Found columns: $($csvColumns -join ', ')"
        }
    }
}

function Test-LdapDisplayName {
    param(
        [Parameter(Mandatory = $true)]
        [string]$LdapDisplayName
    )

    if ($LdapDisplayName -notmatch '^[A-Za-z][A-Za-z0-9]*$') {
        throw "Invalid ldapDisplayName '$LdapDisplayName'. Use ASCII letters and numbers only, start with a letter, and do not include spaces, hyphens, underscores, or special characters. Example: ukDefActualEndDate"
    }
}

function Test-AttributeOid {
    param(
        [Parameter(Mandatory = $true)]
        [string]$AttributeId,
        [Parameter(Mandatory = $true)]
        [string]$LdapDisplayName
    )

    if ($AttributeId -notmatch '^[0-9]+(\.[0-9]+)+$') {
        throw "Invalid attributeId/OID '$AttributeId' for attribute '$LdapDisplayName'. The value must contain digits and dots only. Example: 1.2.840.113556.1.8000.2554.100.1.21"
    }
}

function Convert-ValueTypeToIsSingleValued {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ValueType,
        [Parameter(Mandatory = $true)]
        [string]$LdapDisplayName
    )

    switch ($ValueType.Trim().ToLower()) {
        "single"        { return $true }
        "single-valued" { return $true }
        "singlevalued"  { return $true }
        "multi"         { return $false }
        "multi-valued"  { return $false }
        "multivalued"   { return $false }
        default {
            throw "Invalid ValueType '$ValueType' for attribute '$LdapDisplayName'. Use 'Single' or 'Multi'."
        }
    }
}

function Get-OptionalCsvValue {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Row,
        [Parameter(Mandatory = $true)]
        [string]$ColumnName
    )

    if ($Row.PSObject.Properties.Name -contains $ColumnName) {
        return $Row.$ColumnName
    }

    return $null
}

function Test-RowIsCompletelyBlank {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Row
    )

    foreach ($property in $Row.PSObject.Properties) {
        if (-not [string]::IsNullOrWhiteSpace([string]$property.Value)) {
            return $false
        }
    }

    return $true
}

function Invoke-SchemaCacheRefresh {
    try {
        Write-Host "Requesting schema cache refresh using RootDSE..." -ForegroundColor Cyan
        $rootDseAdsi = [ADSI]"LDAP://RootDSE"
        $rootDseAdsi.Put("schemaUpdateNow", 1)
        $rootDseAdsi.SetInfo()
        Write-Host "Schema cache refresh requested successfully." -ForegroundColor Green
    }
    catch {
        Write-Warning "Schema cache refresh request failed: $($_.Exception.Message)"
        Write-Warning "This does not necessarily mean the schema update failed. Allow AD replication/schema cache refresh to complete naturally, then reopen ADUC and validate."
    }
}

function Get-SchemaAttributeByCN {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SchemaNamingContext,
        [Parameter(Mandatory = $true)]
        [string]$LdapDisplayName
    )

    $attributeDn = "CN=$LdapDisplayName,$SchemaNamingContext"

    try {
        return Get-ADObject -Identity $attributeDn -Properties lDAPDisplayName,attributeID -ErrorAction Stop
    }
    catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
        return $null
    }
    catch {
        if ($_.Exception.Message -like "*Cannot find an object with identity*") {
            return $null
        }
        throw
    }
}

try {
    Write-Host "Loading Active Directory PowerShell module..." -ForegroundColor Cyan
    Import-Module ActiveDirectory -ErrorAction Stop

    Write-Host "Importing CSV file: $CsvPath" -ForegroundColor Cyan
    $rawAttributes = @(Import-Csv -Path $CsvPath)

    if (-not $rawAttributes -or $rawAttributes.Count -eq 0) {
        throw "CSV file is empty or could not be read."
    }

    $requiredColumns = @(
        "ldapDisplayName",
        "adminDisplayName",
        "attributeId",
        "attributeSyntax",
        "oMSyntax",
        "ValueType"
    )

    Test-RequiredCsvColumns -CsvData $rawAttributes -RequiredColumns $requiredColumns

    $totalCsvRows = 0
    $blankRowsSkippedCount = 0
    $processedCount = 0
    $attributesCreatedCount = 0
    $attributesAlreadyExistingCount = 0
    $attributeOidConflictCount = 0
    $attributesFailedCount = 0
    $userClassCheckedCount = 0
    $userClassAddedCount = 0
    $userClassAlreadyAssociatedCount = 0
    $userClassFailedCount = 0

    $attributes = @()
    $rowNumber = 1

    foreach ($row in $rawAttributes) {
        $rowNumber++
        $totalCsvRows++

        if (Test-RowIsCompletelyBlank -Row $row) {
            $blankRowsSkippedCount++
            Write-Warning "Skipping completely blank CSV row $rowNumber."
            continue
        }

        $row | Add-Member -NotePropertyName CsvRowNumber -NotePropertyValue $rowNumber -Force
        $attributes += $row
    }

    if (-not $attributes -or $attributes.Count -eq 0) {
        throw "CSV file contains no usable attribute rows after blank rows were removed."
    }

    Write-Host "Reading Active Directory RootDSE..." -ForegroundColor Cyan
    $rootDse = Get-ADRootDSE -ErrorAction Stop
    $schemaNamingContext = $rootDse.schemaNamingContext

    if (Test-IsBlank -Value $schemaNamingContext) {
        throw "Could not determine the Schema Naming Context from RootDSE."
    }

    Write-Host "Schema Naming Context: $schemaNamingContext" -ForegroundColor Cyan

    Write-Host "Loading existing schema objects into memory for duplicate checks..." -ForegroundColor Cyan
    $allSchemaObjects = @(Get-ADObject -SearchBase $schemaNamingContext -Filter * -Properties lDAPDisplayName,attributeID,objectClass -ErrorAction Stop)
    $allSchemaAttributes = @($allSchemaObjects | Where-Object { $_.ObjectClass -eq "attributeSchema" -or -not [string]::IsNullOrWhiteSpace([string]$_.attributeID) })
    Write-Host "Loaded $($allSchemaAttributes.Count) schema attributes for comparison." -ForegroundColor Cyan

    $attributesToRegisterInUserClass = New-Object System.Collections.ArrayList

    Write-Host ""
    Write-Host "=============================================" -ForegroundColor Cyan
    Write-Host "Phase 1 - Checking and creating schema attributes" -ForegroundColor Cyan
    Write-Host "=============================================" -ForegroundColor Cyan

    foreach ($attribute in $attributes) {
        try {
            $processedCount++
            $currentCsvRow = $attribute.CsvRowNumber

            $ldapDisplayName  = ([string]$attribute.ldapDisplayName).Trim()
            $adminDisplayName = ([string]$attribute.adminDisplayName).Trim()
            $attributeId      = ([string]$attribute.attributeId).Trim()
            $attributeSyntax  = ([string]$attribute.attributeSyntax).Trim()
            $valueType        = ([string]$attribute.ValueType).Trim()

            if (Test-IsBlank -Value $ldapDisplayName) {
                throw "CSV row $currentCsvRow has a blank ldapDisplayName. Check the first column in attributes.csv."
            }

            Test-LdapDisplayName -LdapDisplayName $ldapDisplayName

            if (Test-IsBlank -Value $adminDisplayName) {
                throw "CSV row $currentCsvRow has a blank adminDisplayName for attribute '$ldapDisplayName'."
            }

            if (Test-IsBlank -Value $attributeId) {
                throw "CSV row $currentCsvRow has a blank attributeId/OID for attribute '$ldapDisplayName'."
            }

            Test-AttributeOid -AttributeId $attributeId -LdapDisplayName $ldapDisplayName

            if (Test-IsBlank -Value $attributeSyntax) {
                throw "CSV row $currentCsvRow has a blank attributeSyntax for attribute '$ldapDisplayName'."
            }

            if (Test-IsBlank -Value ([string]$attribute.oMSyntax)) {
                throw "CSV row $currentCsvRow has a blank oMSyntax for attribute '$ldapDisplayName'."
            }

            if (Test-IsBlank -Value $valueType) {
                throw "CSV row $currentCsvRow has a blank ValueType for attribute '$ldapDisplayName'. Use Single or Multi."
            }

            $oMSyntax = [int]$attribute.oMSyntax
            $isSingleValued = Convert-ValueTypeToIsSingleValued -ValueType $valueType -LdapDisplayName $ldapDisplayName

            Write-Host ""
            Write-Host "Processing CSV row $currentCsvRow attribute: $ldapDisplayName" -ForegroundColor Yellow
            Write-Host "ValueType: $valueType" -ForegroundColor Yellow
            Write-Host "isSingleValued: $isSingleValued" -ForegroundColor Yellow
            Write-Host "attributeId/OID: $attributeId" -ForegroundColor Yellow

            # Direct DN check first.
            $existingByCn = Get-SchemaAttributeByCN -SchemaNamingContext $schemaNamingContext -LdapDisplayName $ldapDisplayName

            if ($null -ne $existingByCn) {
                $attributesAlreadyExistingCount++
                Write-Warning "Attribute '$ldapDisplayName' already exists by CN/DN lookup. It will now be checked against the user class."
                if (-not $attributesToRegisterInUserClass.Contains($ldapDisplayName)) {
                    [void]$attributesToRegisterInUserClass.Add($ldapDisplayName)
                }
                continue
            }

            # In-memory lDAPDisplayName check. This catches attributes where CN does not match lDAPDisplayName.
            $existingByLdapDisplayName = $allSchemaAttributes | Where-Object { ([string]$_.lDAPDisplayName).Trim().ToLowerInvariant() -eq $ldapDisplayName.ToLowerInvariant() } | Select-Object -First 1

            if ($existingByLdapDisplayName) {
                $attributesAlreadyExistingCount++
                Write-Warning "Attribute '$ldapDisplayName' already exists by lDAPDisplayName lookup. It will now be checked against the user class."
                if (-not $attributesToRegisterInUserClass.Contains($ldapDisplayName)) {
                    [void]$attributesToRegisterInUserClass.Add($ldapDisplayName)
                }
                continue
            }

            # OID conflict check from in-memory schema list.
            $existingByOid = $allSchemaAttributes | Where-Object { ([string]$_.attributeID).Trim() -eq $attributeId } | Select-Object -First 1

            if ($existingByOid) {
                $existingOidName = ([string]$existingByOid.lDAPDisplayName).Trim()

                if ($existingOidName -eq $ldapDisplayName) {
                    $attributesAlreadyExistingCount++
                    Write-Warning "Attribute '$ldapDisplayName' already exists by matching OID. It will now be checked against the user class."
                    if (-not $attributesToRegisterInUserClass.Contains($ldapDisplayName)) {
                        [void]$attributesToRegisterInUserClass.Add($ldapDisplayName)
                    }
                    continue
                }

                $attributeOidConflictCount++
                Write-Warning "OID '$attributeId' already exists on schema attribute '$existingOidName'. Skipping creation and user-class registration for '$ldapDisplayName'."
                continue
            }

            $otherAttributes = @{
                lDAPDisplayName  = $ldapDisplayName
                adminDisplayName = $adminDisplayName
                attributeID      = $attributeId
                attributeSyntax  = $attributeSyntax
                oMSyntax         = $oMSyntax
                isSingleValued   = $isSingleValued
            }

            $searchFlags = Get-OptionalCsvValue -Row $attribute -ColumnName "searchFlags"
            if (-not (Test-IsBlank -Value ([string]$searchFlags))) {
                $otherAttributes.searchFlags = [int]$searchFlags
            }

            $description = Get-OptionalCsvValue -Row $attribute -ColumnName "description"
            if (-not (Test-IsBlank -Value ([string]$description))) {
                $otherAttributes.description = [string]$description
            }

            $rangeLower = Get-OptionalCsvValue -Row $attribute -ColumnName "rangeLower"
            if (-not (Test-IsBlank -Value ([string]$rangeLower))) {
                $otherAttributes.rangeLower = [int]$rangeLower
            }

            $rangeUpper = Get-OptionalCsvValue -Row $attribute -ColumnName "rangeUpper"
            if (-not (Test-IsBlank -Value ([string]$rangeUpper))) {
                $otherAttributes.rangeUpper = [int]$rangeUpper
            }

            $newAdObjectParams = @{
                Name            = $ldapDisplayName
                Type            = "attributeSchema"
                Path            = $schemaNamingContext
                OtherAttributes = $otherAttributes
                ErrorAction     = "Stop"
            }

            Write-Host "Target schema path: $schemaNamingContext" -ForegroundColor Cyan

            if ($PSCmdlet.ShouldProcess($ldapDisplayName, "Create Active Directory schema attribute")) {
                try {
                    New-ADObject @newAdObjectParams
                    $attributesCreatedCount++
                    Write-Host "Created schema attribute: $ldapDisplayName" -ForegroundColor Green

                    if (-not $attributesToRegisterInUserClass.Contains($ldapDisplayName)) {
                        [void]$attributesToRegisterInUserClass.Add($ldapDisplayName)
                    }

                    $newAttributeObject = [PSCustomObject]@{
                        lDAPDisplayName = $ldapDisplayName
                        attributeID     = $attributeId
                        ObjectClass     = "attributeSchema"
                    }
                    $allSchemaAttributes += $newAttributeObject
                }
                catch {
                    $newObjectError = $_.Exception.Message
                    if ($newObjectError -like "*duplicate LDAP display name*" -or $newObjectError -like "*lDAPDisplayName*already exists*" -or $newObjectError -like "*LDAP display name*duplicate*") {
                        $attributesAlreadyExistingCount++
                        Write-Warning "Attribute '$ldapDisplayName' already exists according to AD schema creation response. It will now be checked against the user class."
                        if (-not $attributesToRegisterInUserClass.Contains($ldapDisplayName)) {
                            [void]$attributesToRegisterInUserClass.Add($ldapDisplayName)
                        }
                        continue
                    }
                    throw
                }
            }
            else {
                Write-Host "WhatIf: Attribute '$ldapDisplayName' was not created. It will not be added to the user class unless it already exists." -ForegroundColor DarkYellow
            }
        }
        catch {
            $attributesFailedCount++
            Write-Error "Failed processing CSV row $($attribute.CsvRowNumber), attribute '$($attribute.ldapDisplayName)': $($_.Exception.Message)"
            continue
        }
    }

    Write-Host ""
    Write-Host "Attributes queued for user class registration: $($attributesToRegisterInUserClass.Count)" -ForegroundColor Cyan

    if ($attributesCreatedCount -gt 0) {
        if ($PSCmdlet.ShouldProcess("Active Directory Schema", "Refresh schema cache after attribute creation")) {
            Write-Host ""
            Write-Host "Refreshing schema cache after attribute creation..." -ForegroundColor Cyan
            Invoke-SchemaCacheRefresh
            Write-Host "Waiting 15 seconds before updating user class..." -ForegroundColor Cyan
            Start-Sleep -Seconds 15
        }
    }
    else {
        Write-Host ""
        Write-Host "No new attributes were created. Continuing to user class association checks for existing attributes." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "=============================================" -ForegroundColor Cyan
    Write-Host "Phase 2 - Checking and updating user class" -ForegroundColor Cyan
    Write-Host "=============================================" -ForegroundColor Cyan

    if ($attributesToRegisterInUserClass.Count -eq 0) {
        Write-Warning "No attributes are queued for user class registration. This means no valid attributes were found or all rows failed."
    }
    else {
        $userClassDn = "CN=User,$schemaNamingContext"
        Write-Host "User class DN: $userClassDn" -ForegroundColor Cyan
        $userClass = Get-ADObject -Identity $userClassDn -Properties mayContain -ErrorAction Stop

        foreach ($attributeName in $attributesToRegisterInUserClass) {
            try {
                $userClassCheckedCount++
                Write-Host ""
                Write-Host "Checking user class registration for attribute: $attributeName" -ForegroundColor Yellow

                $userClass = Get-ADObject -Identity $userClassDn -Properties mayContain -ErrorAction Stop
                $currentMayContain = @($userClass.mayContain)

                if ($currentMayContain -contains $attributeName) {
                    $userClassAlreadyAssociatedCount++
                    Write-Warning "Attribute '$attributeName' is already registered in the user class mayContain list. Skipping."
                    continue
                }

                Write-Host "Attribute '$attributeName' is NOT registered in the user class. Adding now..." -ForegroundColor Cyan

                if ($PSCmdlet.ShouldProcess("user class", "Add '$attributeName' to mayContain")) {
                    Set-ADObject -Identity $userClassDn -Add @{ mayContain = $attributeName } -ErrorAction Stop
                    $userClassAddedCount++
                    Write-Host "Added '$attributeName' to user class mayContain." -ForegroundColor Green
                }
                else {
                    Write-Host "WhatIf: Attribute '$attributeName' was not added to user class mayContain." -ForegroundColor DarkYellow
                }
            }
            catch {
                $userClassFailedCount++
                Write-Error "Failed checking or adding attribute '$attributeName' to user class mayContain: $($_.Exception.Message)"
                continue
            }
        }
    }

    if ($userClassAddedCount -gt 0) {
        if ($PSCmdlet.ShouldProcess("Active Directory Schema", "Refresh schema cache after user class updates")) {
            Write-Host ""
            Write-Host "Refreshing schema cache after user class updates..." -ForegroundColor Cyan
            Invoke-SchemaCacheRefresh
        }
    }
    else {
        Write-Host ""
        Write-Host "No attributes were newly added to the user class, so final schema cache refresh was not required." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "=============================================" -ForegroundColor Cyan
    Write-Host "AD Schema Attribute Creation and User Class Summary" -ForegroundColor Cyan
    Write-Host "=============================================" -ForegroundColor Cyan
    Write-Host "CSV rows read:                          $totalCsvRows"
    Write-Host "Blank rows skipped:                     $blankRowsSkippedCount"
    Write-Host "CSV attributes processed:               $processedCount"
    Write-Host ""
    Write-Host "Attributes created:                     $attributesCreatedCount" -ForegroundColor Green
    Write-Host "Attributes already existing:            $attributesAlreadyExistingCount" -ForegroundColor Yellow
    Write-Host "OID conflicts skipped:                  $attributeOidConflictCount" -ForegroundColor Yellow
    Write-Host "Attribute processing failures:          $attributesFailedCount" -ForegroundColor Red
    Write-Host ""
    Write-Host "Attributes queued for user class:       $($attributesToRegisterInUserClass.Count)" -ForegroundColor Cyan
    Write-Host "User class attributes checked:          $userClassCheckedCount"
    Write-Host "Attributes added to user class:         $userClassAddedCount" -ForegroundColor Green
    Write-Host "Already registered in user class:       $userClassAlreadyAssociatedCount" -ForegroundColor Yellow
    Write-Host "User class registration failures:       $userClassFailedCount" -ForegroundColor Red
    Write-Host "=============================================" -ForegroundColor Cyan

    if (($attributesFailedCount -gt 0) -or ($userClassFailedCount -gt 0)) {
        Write-Warning "Completed with failures. Review the row-level errors above."
    }
    else {
        Write-Host "Completed successfully." -ForegroundColor Green
    }

    Write-Host ""
    Write-Host "Next steps:" -ForegroundColor Cyan
    Write-Host "1. Allow AD schema replication to complete."
    Write-Host "2. Close and reopen ADUC."
    Write-Host "3. Enable View > Advanced Features in ADUC."
    Write-Host "4. Open a user object and check the Attribute Editor tab."
    Write-Host "5. Test populating one of the new attributes using Set-ADUser with Add or Replace."
}
catch {
    Write-Error $_.Exception.Message
    throw
}
