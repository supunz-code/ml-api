from androguard.core.apk import APK

def extract_features(apk_path, columns):
    apk = APK(apk_path)
    permissions = apk.get_permissions()

    features = {col: 0 for col in columns}

    for p in permissions:
        # normalize permission name
        p = p.split('.')[-1]
        if p in features:
            features[p] = 1

    return features