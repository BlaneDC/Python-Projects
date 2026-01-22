<#
.SYNOPSIS
    Creates a new Active Directory user account.

.DESCRIPTION
    This script creates a new Active Directory user with specified properties.
    It includes validation, error handling, and supports common user attributes.

.PARAMETER FirstName
    The first name of the user.

.PARAMETER LastName
    The last name of the user.

.PARAMETER Username
    The SAM account name (username) for the user. If not specified, it will be generated from FirstName.LastName.

.PARAMETER Password
    The initial password for the user account. If not specified, a secure password will be prompted.

.PARAMETER Email
    The email address for the user.

.PARAMETER Department
    The department the user belongs to.

.PARAMETER JobTitle
    The job title of the user.

.PARAMETER OrganizationalUnit
    The Distinguished Name of the OU where the user will be created. If not specified, uses default Users container.

.PARAMETER Description
    A description for the user account.

.PARAMETER Enabled
    Whether the account should be enabled upon creation. Default is $true.

.PARAMETER ChangePasswordAtLogon
    Whether the user must change password at next logon. Default is $true.

.EXAMPLE
    .\New-ADUserScript.ps1 -FirstName "John" -LastName "Doe" -Email "john.doe@company.com" -Department "IT"

.EXAMPLE
    .\New-ADUserScript.ps1 -FirstName "Jane" -LastName "Smith" -Username "jsmith" -Password (ConvertTo-SecureString "P@ssw0rd123!" -AsPlainText -Force) -OrganizationalUnit "OU=Users,OU=Company,DC=domain,DC=com" -JobTitle "Developer" -Enabled $true

.NOTES
    Requires Active Directory PowerShell module and appropriate permissions.
    Author: Your Name
    Version: 1.0
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$FirstName,

    [Parameter(Mandatory = $true)]
    [string]$LastName,

    [Parameter(Mandatory = $false)]
    [string]$Username,

    [Parameter(Mandatory = $false)]
    [SecureString]$Password,

    [Parameter(Mandatory = $false)]
    [string]$Email,

    [Parameter(Mandatory = $false)]
    [string]$Department,

    [Parameter(Mandatory = $false)]
    [string]$JobTitle,

    [Parameter(Mandatory = $false)]
    [string]$OrganizationalUnit,

    [Parameter(Mandatory = $false)]
    [string]$Description,

    [Parameter(Mandatory = $false)]
    [bool]$Enabled = $true,

    [Parameter(Mandatory = $false)]
    [bool]$ChangePasswordAtLogon = $true
)

# Import Active Directory module
try {
    Import-Module ActiveDirectory -ErrorAction Stop
    Write-Host "Active Directory module loaded successfully." -ForegroundColor Green
}
catch {
    Write-Error "Failed to load Active Directory module. Please ensure it is installed and you have the necessary permissions."
    Write-Error $_.Exception.Message
    exit 1
}

# Generate username if not provided
if (-not $Username) {
    $Username = "$FirstName.$LastName".ToLower()
    Write-Host "Username not specified. Generated username: $Username" -ForegroundColor Yellow
}

# Check if user already exists
try {
    $existingUser = Get-ADUser -Filter "SamAccountName -eq '$Username'" -ErrorAction SilentlyContinue
    if ($existingUser) {
        Write-Error "User '$Username' already exists in Active Directory."
        exit 1
    }
}
catch {
    Write-Error "Error checking for existing user: $($_.Exception.Message)"
    exit 1
}

# Prompt for password if not provided
if (-not $Password) {
    Write-Host "Please enter a password for the new user:" -ForegroundColor Yellow
    $Password = Read-Host -AsSecureString -Prompt "Password"
    $ConfirmPassword = Read-Host -AsSecureString -Prompt "Confirm Password"

    # Convert SecureStrings to plain text for comparison
    $pwd1 = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password))
    $pwd2 = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($ConfirmPassword))

    if ($pwd1 -ne $pwd2) {
        Write-Error "Passwords do not match. User creation aborted."
        exit 1
    }
}

# Build user properties hashtable
$userProperties = @{
    GivenName           = $FirstName
    Surname             = $LastName
    SamAccountName      = $Username
    UserPrincipalName   = if ($Email) { $Email } else { "$Username@$((Get-ADDomain).DNSRoot)" }
    Name                = "$FirstName $LastName"
    DisplayName         = "$FirstName $LastName"
    AccountPassword     = $Password
    Enabled             = $Enabled
    ChangePasswordAtLogon = $ChangePasswordAtLogon
}

# Add optional properties if provided
if ($Email) {
    $userProperties.EmailAddress = $Email
}

if ($Department) {
    $userProperties.Department = $Department
}

if ($JobTitle) {
    $userProperties.Title = $JobTitle
}

if ($Description) {
    $userProperties.Description = $Description
}

if ($OrganizationalUnit) {
    $userProperties.Path = $OrganizationalUnit
}

# Create the user
try {
    Write-Host "`nCreating Active Directory user..." -ForegroundColor Cyan
    Write-Host "Username: $Username" -ForegroundColor Cyan
    Write-Host "Full Name: $FirstName $LastName" -ForegroundColor Cyan

    New-ADUser @userProperties -ErrorAction Stop

    Write-Host "`nUser '$Username' created successfully!" -ForegroundColor Green

    # Display user details
    Write-Host "`nUser Details:" -ForegroundColor Yellow
    Get-ADUser -Identity $Username -Properties * | Select-Object `
        SamAccountName,
        Name,
        GivenName,
        Surname,
        UserPrincipalName,
        EmailAddress,
        Department,
        Title,
        Description,
        Enabled,
        DistinguishedName | Format-List
}
catch {
    Write-Error "Failed to create user: $($_.Exception.Message)"
    exit 1
}

Write-Host "User creation process completed." -ForegroundColor Green
