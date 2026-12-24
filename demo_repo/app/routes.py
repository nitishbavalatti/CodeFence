from app.auth_service import AuthService

auth = AuthService()

def handle_login(request):
    return auth.login(request.username, request.password)

def handle_logout(request):
    return auth.logout(request.session_id)
