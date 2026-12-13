Profiles
========

A profile groups several commands (the *steps*) run one after the other on a coffer.
The profiles are described in a YAML file, ``~/.pycoffer-profiles.yml`` by default
(``-P`` to use another one).

.. code-block:: yaml

    daily:
      description: Everything I want in my coffer
      coffer: confidential          # optional : the default coffer is used otherwise
      steps:
        - plugin: rsync             # the name of the plugin (its entry point)
          source: ~/Documents
          target: documents
        - plugin: chrome
          categories: [bookmarks, history, passwords]
          passwords: ~/Downloads/chrome-passwords.csv   # CSV exported by Chrome

Commands :

.. code-block:: bash

    pycoffer profile ls                 # list the profiles
    pycoffer profile show daily
    pycoffer profile check [daily]      # validate without running anything
    pycoffer profile plugins            # plugins usable in a profile, and their parameters
    pycoffer profile run daily --dry    # only show what would be done
    pycoffer profile run daily

Every step is checked before the first one is run. By default the first failure stops
the profile (the steps already done are kept) : use ``--keep-going`` to run the others.
``-f`` overrides the coffer of the profile.

Writing a plugin for the profiles
---------------------------------

Inherit :class:`pycoffer.plugins.ProfileInterface`, describe the parameters and implement
``profile_run`` : nothing else has to change in pycoffer.

.. code-block:: python

    class Hello(CofferPlugin, ProfileInterface):
        profile_mode = 'r'                      # 'r' if the coffer is never changed
        profile_params = {'who': 'Who to greet.'}
        profile_required = ('who',)

        def profile_run(self, dry=False, who=None):
            return [f'hello {who}']             # the lines shown to the user
