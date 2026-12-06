.. _authentication_module:

:mod:`pyramid.authentication`
--------------------------------

Helper Classes
~~~~~~~~~~~~~~

.. automodule:: pyramid.authentication

  .. autoclass:: SessionAuthenticationHelper
     :members:

  .. autoclass:: AuthTktCookieHelper
     :members:

Helper Functions
~~~~~~~~~~~~~~~~

  .. autofunction:: extract_http_basic_credentials

  .. autoclass:: HTTPBasicCredentials
     :members:

Authentication Policies
~~~~~~~~~~~~~~~~~~~~~~~

Authentication policies have been deprecated by the new security system.  See
:ref:`upgrading_auth_20` for more information.

  .. autoclass:: AuthTktAuthenticationPolicy
     :members:
     :inherited-members:

  .. autoclass:: RemoteUserAuthenticationPolicy
     :members:
     :inherited-members:

  .. autoclass:: SessionAuthenticationPolicy
     :members:
     :inherited-members:

  .. autoclass:: BasicAuthAuthenticationPolicy
     :members:
     :inherited-members:

  .. autoclass:: RepozeWho1AuthenticationPolicy
     :members:
     :inherited-members:

Ticket Revocation
~~~~~~~~~~~~~~~~~

The ``revocation`` argument of :class:`AuthTktAuthenticationPolicy` and
:class:`AuthTktCookieHelper` accepts a :class:`pyramid.revocation.RevocationStore`,
a filesystem path to a shared revocation table, or ``None``.  The store is
documented in its own module:

.. automodule:: pyramid.revocation

  .. autoclass:: RevocationStore
     :members:

  .. autofunction:: ticket_fingerprint

  .. autofunction:: ticket_signature
