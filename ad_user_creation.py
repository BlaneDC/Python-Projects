#!/usr/bin/env python3
"""
Active Directory User Creation Script

This script creates user accounts in Active Directory using the ldap3 library.
It supports creating users with various attributes like name, email, organizational unit, etc.

Requirements:
    - ldap3 library: pip install ldap3
    - Access to an Active Directory server
    - Appropriate permissions to create users

Author: Claude
Date: 2026-01-13
"""

import sys
from ldap3 import Server, Connection, ALL, NTLM, MODIFY_REPLACE, extend
from ldap3.core.exceptions import LDAPException
from getpass import getpass


class ADUserCreator:
    """Class to handle Active Directory user creation operations."""

    def __init__(self, server_url, domain, admin_user, admin_password, use_ssl=True):
        """
        Initialize the AD connection.

        Args:
            server_url (str): LDAP server URL (e.g., 'ldap.example.com')
            domain (str): Domain name (e.g., 'EXAMPLE')
            admin_user (str): Administrator username
            admin_password (str): Administrator password
            use_ssl (bool): Whether to use SSL/TLS connection
        """
        self.server_url = server_url
        self.domain = domain
        self.admin_user = admin_user
        self.admin_password = admin_password

        # Create server object
        self.server = Server(server_url, get_info=ALL, use_ssl=use_ssl)

        # Create connection
        self.conn = None

    def connect(self):
        """Establish connection to Active Directory."""
        try:
            user_dn = f"{self.domain}\\{self.admin_user}"
            self.conn = Connection(
                self.server,
                user=user_dn,
                password=self.admin_password,
                authentication=NTLM,
                auto_bind=True
            )
            print(f"✓ Successfully connected to {self.server_url}")
            return True
        except LDAPException as e:
            print(f"✗ Failed to connect to AD: {e}")
            return False

    def disconnect(self):
        """Close the AD connection."""
        if self.conn:
            self.conn.unbind()
            print("✓ Disconnected from Active Directory")

    def create_user(self, user_data):
        """
        Create a new user in Active Directory.

        Args:
            user_data (dict): Dictionary containing user information
                Required keys:
                    - username: Login username (sAMAccountName)
                    - first_name: User's first name
                    - last_name: User's last name
                    - ou_path: Organizational Unit path (e.g., 'OU=Users,DC=example,DC=com')
                    - password: Initial password for the user
                Optional keys:
                    - email: Email address
                    - display_name: Display name (defaults to 'first_name last_name')
                    - description: User description
                    - telephone: Phone number
                    - office: Office location
                    - title: Job title
                    - department: Department name

        Returns:
            bool: True if user was created successfully, False otherwise
        """
        # Validate required fields
        required_fields = ['username', 'first_name', 'last_name', 'ou_path', 'password']
        for field in required_fields:
            if field not in user_data:
                print(f"✗ Missing required field: {field}")
                return False

        # Build the distinguished name (DN)
        username = user_data['username']
        ou_path = user_data['ou_path']
        user_dn = f"CN={user_data['first_name']} {user_data['last_name']},{ou_path}"

        # Set display name
        display_name = user_data.get('display_name', f"{user_data['first_name']} {user_data['last_name']}")

        # Build user principal name (UPN)
        domain_components = [dc.split('=')[1] for dc in ou_path.split(',') if dc.startswith('DC=')]
        domain_name = '.'.join(domain_components)
        user_principal_name = f"{username}@{domain_name}"

        # Prepare attributes
        attributes = {
            'objectClass': ['top', 'person', 'organizationalPerson', 'user'],
            'sAMAccountName': username,
            'userPrincipalName': user_principal_name,
            'givenName': user_data['first_name'],
            'sn': user_data['last_name'],
            'displayName': display_name,
            'cn': display_name,
        }

        # Add optional attributes
        if 'email' in user_data:
            attributes['mail'] = user_data['email']
        if 'description' in user_data:
            attributes['description'] = user_data['description']
        if 'telephone' in user_data:
            attributes['telephoneNumber'] = user_data['telephone']
        if 'office' in user_data:
            attributes['physicalDeliveryOfficeName'] = user_data['office']
        if 'title' in user_data:
            attributes['title'] = user_data['title']
        if 'department' in user_data:
            attributes['department'] = user_data['department']

        try:
            # Create the user
            self.conn.add(user_dn, attributes=attributes)

            if self.conn.result['result'] == 0:
                print(f"✓ User '{username}' created successfully")

                # Set the password and enable the account
                if self.set_password_and_enable(user_dn, user_data['password']):
                    print(f"✓ Password set and account enabled for '{username}'")
                    return True
                else:
                    print(f"⚠ User created but failed to set password for '{username}'")
                    return False
            else:
                print(f"✗ Failed to create user: {self.conn.result['description']}")
                return False

        except LDAPException as e:
            print(f"✗ Error creating user '{username}': {e}")
            return False

    def set_password_and_enable(self, user_dn, password):
        """
        Set user password and enable the account.

        Args:
            user_dn (str): Distinguished name of the user
            password (str): Password to set

        Returns:
            bool: True if successful, False otherwise
        """
        try:
            # Encode password for AD (UTF-16-LE with quotes)
            password_encoded = f'"{password}"'.encode('utf-16-le')

            # Set password
            self.conn.modify(user_dn, {
                'unicodePwd': [(MODIFY_REPLACE, [password_encoded])]
            })

            if self.conn.result['result'] != 0:
                print(f"✗ Failed to set password: {self.conn.result['description']}")
                return False

            # Enable account (userAccountControl = 512 for normal account enabled)
            self.conn.modify(user_dn, {
                'userAccountControl': [(MODIFY_REPLACE, [512])]
            })

            if self.conn.result['result'] != 0:
                print(f"✗ Failed to enable account: {self.conn.result['description']}")
                return False

            return True

        except LDAPException as e:
            print(f"✗ Error setting password/enabling account: {e}")
            return False

    def user_exists(self, username):
        """
        Check if a user already exists in AD.

        Args:
            username (str): Username to check

        Returns:
            bool: True if user exists, False otherwise
        """
        try:
            search_base = ','.join([f"DC={dc}" for dc in self.domain.split('.')])
            self.conn.search(
                search_base=search_base,
                search_filter=f'(sAMAccountName={username})',
                attributes=['sAMAccountName']
            )
            return len(self.conn.entries) > 0
        except LDAPException as e:
            print(f"✗ Error checking if user exists: {e}")
            return False


def main():
    """Main function with example usage."""

    print("=" * 60)
    print("Active Directory User Creation Script")
    print("=" * 60)
    print()

    # Configuration - Update these with your AD details
    AD_SERVER = input("Enter AD Server URL (e.g., ldap.example.com): ").strip()
    AD_DOMAIN = input("Enter Domain (e.g., EXAMPLE): ").strip()
    ADMIN_USER = input("Enter Admin Username: ").strip()
    ADMIN_PASSWORD = getpass("Enter Admin Password: ")

    print()

    # Create AD connector
    ad_creator = ADUserCreator(
        server_url=AD_SERVER,
        domain=AD_DOMAIN,
        admin_user=ADMIN_USER,
        admin_password=ADMIN_PASSWORD,
        use_ssl=True
    )

    # Connect to AD
    if not ad_creator.connect():
        print("Failed to connect to Active Directory. Exiting.")
        sys.exit(1)

    try:
        # Get user information
        print("\nEnter new user details:")
        print("-" * 60)

        username = input("Username (sAMAccountName): ").strip()

        # Check if user already exists
        if ad_creator.user_exists(username):
            print(f"✗ User '{username}' already exists in Active Directory")
            return

        first_name = input("First Name: ").strip()
        last_name = input("Last Name: ").strip()
        email = input("Email Address (optional): ").strip()
        ou_path = input("OU Path (e.g., OU=Users,DC=example,DC=com): ").strip()
        password = getpass("Initial Password: ")

        # Optional fields
        title = input("Job Title (optional): ").strip()
        department = input("Department (optional): ").strip()
        office = input("Office Location (optional): ").strip()
        telephone = input("Phone Number (optional): ").strip()
        description = input("Description (optional): ").strip()

        # Prepare user data
        user_data = {
            'username': username,
            'first_name': first_name,
            'last_name': last_name,
            'ou_path': ou_path,
            'password': password,
        }

        # Add optional fields if provided
        if email:
            user_data['email'] = email
        if title:
            user_data['title'] = title
        if department:
            user_data['department'] = department
        if office:
            user_data['office'] = office
        if telephone:
            user_data['telephone'] = telephone
        if description:
            user_data['description'] = description

        print("\n" + "=" * 60)
        print("Creating user...")
        print("=" * 60)

        # Create the user
        success = ad_creator.create_user(user_data)

        if success:
            print("\n✓ User creation completed successfully!")
        else:
            print("\n✗ User creation failed. Check the errors above.")

    finally:
        # Always disconnect
        ad_creator.disconnect()


if __name__ == "__main__":
    main()
